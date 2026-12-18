import Foundation
import LensMateCore

/// Private-route detection and speech gating.
///
/// Honest boundary: the glasses speaker is driven over the BLE link as
/// sealed audio frames; it is not an `AVAudioSession` output port, so
/// route detection can never report `.glasses`. Only the link layer may
/// assert that route, and only while it is actually streaming answer
/// audio to the glasses. What `AVAudioSession` can prove is a verified
/// private accessory (wired headphones, Bluetooth headphones). Every
/// other output — built-in speaker, receiver, AirPlay (could be a room
/// speaker or TV), USB, car audio, unknown, or a mix — is text-only.
/// The phone speaker is never a fallback, including mid-sentence.

/// One output port as reported by the audio session, reduced to the
/// raw port-type string so classification is pure and testable without
/// AVFoundation. Values mirror `AVAudioSession.Port` raw values.
public struct AudioOutputPort: Sendable, Equatable {
    public let portTypeRawValue: String
    public init(portTypeRawValue: String) {
        self.portTypeRawValue = portTypeRawValue
    }
}

public enum PrivateRouteClassifier {
    /// Port types that keep speech in the owner's ear. Bluetooth HFP
    /// is included only as an output the owner paired as a headset;
    /// if device testing shows it can land on a car kit, remove it —
    /// fail closed first.
    static let privatePortTypes: Set<String> = [
        "Headphones",       // AVAudioSession.Port.headphones
        "BluetoothA2DPOutput",
        "BluetoothHFP",
        "BluetoothLE",
    ]

    /// Classify the full current output set. Speech is private only
    /// when there is at least one output and *every* output is a
    /// verified private type. A single non-private output (for example
    /// speaker + headphones during a transition) fails closed.
    public static func classify(outputs: [AudioOutputPort]) -> AudioRoute {
        guard !outputs.isEmpty else { return .unknown }
        if outputs.contains(where: { $0.portTypeRawValue == "Speaker" }) {
            return .phoneSpeaker
        }
        if outputs.contains(where: { $0.portTypeRawValue == "Receiver" }) {
            return .receiver
        }
        guard outputs.allSatisfy({ privatePortTypes.contains($0.portTypeRawValue) })
        else { return .unknown }
        return .verifiedPrivateAccessory
    }
}

/// Speech lifecycle gate. Pure state machine: the AVFoundation
/// controller executes `start`/`stop` effects, this type decides.
/// Any route change, disconnect, interruption, or device-state change
/// that makes `playbackDecision` text-only stops speech immediately;
/// speech never resumes by itself after a stop — the owner must ask
/// again while a private route is verified.
public struct PrivateSpeechGate: Sendable, Equatable {
    public enum State: String, Sendable, Equatable {
        case idle
        case speaking
        /// Stopped because privacy could no longer be proven. The
        /// answer remains available as text.
        case stoppedTextOnly
    }

    public private(set) var state: State = .idle
    public private(set) var stopReason: String?

    public init() {}

    /// Ask permission to start speaking `answerText`. Returns the
    /// decision; state moves to `.speaking` only on `.speak`.
    public mutating func requestStart(
        answerText: String,
        device: DeviceState,
        currentRoute: AudioRoute
    ) -> PlaybackDecision {
        guard !answerText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else {
            state = .stoppedTextOnly
            stopReason = "There is no answer to read aloud."
            return .textOnly(reason: stopReason!)
        }
        let decision = playbackDecision(device: device, currentRoute: currentRoute)
        switch decision {
        case .speak:
            state = .speaking
            stopReason = nil
        case .textOnly(let reason):
            state = .stoppedTextOnly
            stopReason = reason
        }
        return decision
    }

    /// Re-evaluate while speaking (route change, disconnect,
    /// interruption, mute/private-audio change). Returns true when
    /// the controller must stop the synthesizer now.
    @discardableResult
    public mutating func reevaluate(
        device: DeviceState,
        currentRoute: AudioRoute
    ) -> Bool {
        guard state == .speaking else { return false }
        switch playbackDecision(device: device, currentRoute: currentRoute) {
        case .speak:
            return false
        case .textOnly(let reason):
            state = .stoppedTextOnly
            stopReason = reason
            return true
        }
    }

    /// Owner pressed stop, or speech finished normally.
    public mutating func finish() {
        state = .idle
        stopReason = nil
    }

    /// Interruption began (call, alarm, another app). Stop; do not
    /// auto-resume when the interruption ends.
    @discardableResult
    public mutating func interruptionBegan() -> Bool {
        guard state == .speaking else { return false }
        state = .stoppedTextOnly
        stopReason = "Speech stopped. Showing the answer as text."
        return true
    }
}
