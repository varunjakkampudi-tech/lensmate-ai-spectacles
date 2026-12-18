import Foundation
import LensMateCore

#if os(iOS) && canImport(AVFoundation)
import AVFoundation

/// Text-to-speech that can only run on a verified private route.
///
/// Structure only until device-proven: not compiled in this
/// repository's Linux CI and never run on an iPhone. The rules it must
/// keep on device (docs/acceptance.md, private-audio check):
/// - Route is checked from `AVAudioSession.currentRoute` immediately
///   before speaking and on every route-change notification.
/// - The session category never overrides output to the speaker;
///   `overrideOutputAudioPort` is never called anywhere in this app.
/// - Disconnect, route loss, interruption, or media-services reset
///   stops the synthesizer immediately and speech does not resume.
/// - The glasses BLE speaker is not an AVAudioSession port, so this
///   controller can only ever verify a private accessory. Answer
///   audio for the glasses themselves travels as sealed BLE frames
///   under the link layer's own route assertion.
@MainActor
public final class PrivateSpeechController: NSObject {
    public private(set) var gate = PrivateSpeechGate()
    /// Called on the main actor after every gate change.
    public var onGateChange: (@MainActor (PrivateSpeechGate) -> Void)?

    private let synthesizer = AVSpeechSynthesizer()
    private let deviceProvider: @MainActor () -> DeviceState
    private var observers: [NSObjectProtocol] = []

    public init(deviceProvider: @escaping @MainActor () -> DeviceState) {
        self.deviceProvider = deviceProvider
        super.init()
        synthesizer.delegate = self
        let center = NotificationCenter.default
        observers.append(center.addObserver(
            forName: AVAudioSession.routeChangeNotification,
            object: AVAudioSession.sharedInstance(), queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.reevaluate() }
        })
        observers.append(center.addObserver(
            forName: AVAudioSession.interruptionNotification,
            object: AVAudioSession.sharedInstance(), queue: .main
        ) { [weak self] notification in
            let raw = notification.userInfo?[AVAudioSessionInterruptionTypeKey]
                as? UInt
            MainActor.assumeIsolated {
                guard let self,
                      raw == AVAudioSession.InterruptionType.began.rawValue
                else { return }
                if self.gate.interruptionBegan() { self.stopSynthesizer() }
                self.publish()
            }
        })
        observers.append(center.addObserver(
            forName: AVAudioSession.mediaServicesWereResetNotification,
            object: AVAudioSession.sharedInstance(), queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                if self.gate.interruptionBegan() { self.stopSynthesizer() }
                self.publish()
            }
        })
    }

    deinit {
        observers.forEach(NotificationCenter.default.removeObserver)
    }

    /// Current route from the live audio session. Reading the route
    /// does not activate the session or prompt for anything.
    public static func currentRoute() -> AudioRoute {
        let outputs = AVAudioSession.sharedInstance().currentRoute.outputs
            .map { AudioOutputPort(portTypeRawValue: $0.portType.rawValue) }
        return PrivateRouteClassifier.classify(outputs: outputs)
    }

    /// Start speaking only if the gate approves the live route.
    /// Returns the decision so the UI can show the text-only reason.
    @discardableResult
    public func speak(answerText: String) -> PlaybackDecision {
        let decision = gate.requestStart(
            answerText: answerText,
            device: deviceProvider(),
            currentRoute: Self.currentRoute())
        publish()
        guard case .speak = decision else { return decision }
        do {
            let session = AVAudioSession.sharedInstance()
            // Playback + spoken audio; Bluetooth A2DP allowed so a
            // verified headset stays the route. No AirPlay, no
            // speaker override, no mixing that could mask a reroute.
            try session.setCategory(
                .playback, mode: .spokenAudio, options: [.allowBluetoothA2DP])
            try session.setActive(true)
        } catch {
            _ = gate.interruptionBegan()
            publish()
            return .textOnly(
                reason: "Private audio is unavailable. Showing the answer as text.")
        }
        // Re-check after activation: activating can change the route,
        // and a route that is no longer private must not speak.
        if gate.reevaluate(device: deviceProvider(), currentRoute: Self.currentRoute()) {
            stopSynthesizer()
            publish()
            return .textOnly(
                reason: gate.stopReason
                    ?? "Audio route is not private. Showing the answer as text.")
        }
        let utterance = AVSpeechUtterance(string: answerText)
        utterance.rate = AVSpeechUtteranceDefaultSpeechRate
        synthesizer.speak(utterance)
        return decision
    }

    /// Owner stop button. Also called by the app on disconnect.
    public func stop() {
        if gate.state == .speaking { stopSynthesizer() }
        gate.finish()
        publish()
    }

    /// Re-check privacy against fresh device state and live route.
    /// The app calls this whenever device state changes (disconnect,
    /// private-audio loss); notifications call it on route changes.
    public func reevaluate() {
        if gate.reevaluate(device: deviceProvider(), currentRoute: Self.currentRoute()) {
            stopSynthesizer()
        }
        publish()
    }

    private func stopSynthesizer() {
        synthesizer.stopSpeaking(at: .immediate)
        try? AVAudioSession.sharedInstance().setActive(
            false, options: .notifyOthersOnDeactivation)
    }

    private func publish() {
        onGateChange?(gate)
    }
}

extension PrivateSpeechController: AVSpeechSynthesizerDelegate {
    public nonisolated func speechSynthesizer(
        _ synthesizer: AVSpeechSynthesizer,
        didFinish utterance: AVSpeechUtterance
    ) {
        Task { @MainActor [weak self] in
            guard let self, self.gate.state == .speaking else { return }
            self.gate.finish()
            try? AVAudioSession.sharedInstance().setActive(
                false, options: .notifyOthersOnDeactivation)
            self.publish()
        }
    }

    public nonisolated func speechSynthesizer(
        _ synthesizer: AVSpeechSynthesizer,
        didCancel utterance: AVSpeechUtterance
    ) {
        // Cancellation follows our own stop paths; gate already set.
    }
}
#endif
