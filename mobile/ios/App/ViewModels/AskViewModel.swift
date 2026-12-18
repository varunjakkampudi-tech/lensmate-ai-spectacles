import Foundation
import LensMateAudio
import LensMateBroker
import LensMateCore

/// One deliberate ask: question + one capture, sent only with
/// per-send cloud consent bound to that exact capture and question.
///
/// Capture sources, all deliberate and labelled truthfully: a verified
/// glasses capture (sealed-media path), one photo chosen in the system
/// picker, or one photo taken with the phone camera. Attaching a phone
/// photo bypasses nothing — fail-closed order is device state
/// (including physical mute) first, then capture presence, then
/// question, then consent, then broker configuration, and the broker
/// client re-checks device state and consent before token/network.
/// Consent defaults off, resets after every attempt, and is
/// invalidated if the capture or question changes after it is given.
/// There is deliberately no "always allow".
///
/// The answer is always shown as text. Speech is owner-started only,
/// only on a verified private route (`PrivateSpeechController`), and
/// stops immediately on route loss or disconnect. The phone speaker
/// is never a fallback.
@MainActor
final class AskViewModel: ObservableObject {
    @Published var question = ""
    @Published var consentGranted = false {
        didSet {
            // Bind consent to the exact capture + question it was
            // given for; turning it off clears the binding.
            consentBinding = consentGranted
                ? capture.map { AskConsentBinding(capture: $0, question: question) }
                : nil
        }
    }
    @Published private(set) var answerText = ""
    @Published private(set) var message = ""
    @Published private(set) var isSending = false
    /// The one deliberate capture attached to this ask, if any.
    @Published private(set) var capture: AskCapture?
    @Published private(set) var speechGate = PrivateSpeechGate()

    private var consentBinding: AskConsentBinding?
    private let app: AppModel
    private let dependencies: AppDependencies
    #if os(iOS)
    private var speechController: PrivateSpeechController?
    #endif

    init(app: AppModel, dependencies: AppDependencies) {
        self.app = app
        self.dependencies = dependencies
        #if os(iOS)
        let controller = PrivateSpeechController(
            deviceProvider: { [app] in app.device })
        controller.onGateChange = { [weak self] gate in
            self?.speechGate = gate
        }
        speechController = controller
        #endif
    }

    // MARK: Capture attachment

    /// Attach one deliberate phone photo (picker or camera, already
    /// re-encoded to JPEG by the view layer). Replacing the capture
    /// invalidates any consent given for the previous one.
    func attachPhoneCapture(jpegData: Data, source: AskCaptureSource) {
        guard source.isPhoneCapture else {
            message = "That capture source is not available here."
            return
        }
        attach(jpegData: jpegData, source: source)
    }

    /// Attach a glasses capture released by sealed-media ingestion.
    /// Unverified or unsolicited media is refused, never downgraded.
    func attachVerifiedGlassesCapture(
        assembledJPEG: Data,
        authenticatedSessionID: UInt32,
        requestID: UInt32
    ) {
        do {
            setCapture(try AskCapture.verifiedGlassesCapture(
                assembledJPEG: assembledJPEG,
                authenticatedSessionID: authenticatedSessionID,
                requestID: requestID))
        } catch {
            message = "Glasses capture could not be verified. Nothing was attached."
        }
    }

    func removeCapture() {
        setCapture(nil)
        message = "Capture removed. Nothing was sent or saved."
    }

    private func attach(jpegData: Data, source: AskCaptureSource) {
        do {
            setCapture(try AskCapture(jpegData: jpegData, source: source))
            message = ""
        } catch AskCaptureError.tooLarge {
            message = "That photo is too large to send. Choose a smaller one."
        } catch {
            message = "That photo could not be attached. Choose a different one."
        }
    }

    private func setCapture(_ newCapture: AskCapture?) {
        capture = newCapture
        // Consent never carries across captures.
        consentGranted = false
        consentBinding = nil
    }

    // MARK: Send gating

    /// Why sending is refused right now, or nil when it may proceed.
    var blockReason: String? {
        if let reason = app.device.askBlockReason { return reason }
        if capture == nil {
            return "No capture yet. Use the glasses control, or choose or take one photo."
        }
        if question.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Type a question first."
        }
        if !consentGranted {
            return "Cloud consent is off. Turn it on for this send only."
        }
        if consentBinding?.matches(capture: capture, question: question) != true {
            return "Consent was given for a different capture or question. Turn it on again."
        }
        if dependencies.makeBrokerClient() == nil {
            return "Broker is not configured. Add its HTTPS address in Settings."
        }
        return nil
    }

    var canSend: Bool { blockReason == nil && !isSending }

    func send() async {
        guard !isSending else { return }
        if let reason = blockReason {
            message = reason
            return
        }
        guard let broker = dependencies.makeBrokerClient(), let capture else {
            message = "Ask refused. Check Settings and try again."
            return
        }
        isSending = true
        defer {
            isSending = false
            consentGranted = false
            consentBinding = nil
        }
        do {
            let response = try await broker.ask(
                BrokerAskRequest(question: question, imageJPEG: capture.jpegData),
                device: app.device,
                consent: BrokerConsent.grantedForSingleSend()
            )
            answerText = response.answerText
            message = audioStatus
        } catch {
            // Broker errors carry no token, body, or answer by design.
            answerText = ""
            message = Self.describe(error)
        }
    }

    // MARK: Private speech

    /// Plain-language private-audio state for the current answer.
    var audioStatus: String {
        if speechGate.state == .speaking {
            return "Reading aloud on the verified private route."
        }
        if let reason = speechGate.stopReason {
            return reason
        }
        switch playbackDecision(device: app.device, currentRoute: dependencies.audioRoute()) {
        case .speak:
            return "Private audio route verified. Tap Listen to hear the answer."
        case .textOnly(let reason):
            return reason
        }
    }

    var canListen: Bool {
        guard !answerText.isEmpty, speechGate.state != .speaking else {
            return false
        }
        if case .speak = playbackDecision(
            device: app.device, currentRoute: dependencies.audioRoute()) {
            return true
        }
        return false
    }

    var isSpeaking: Bool { speechGate.state == .speaking }

    /// Owner-started speech only; never auto-plays on answer arrival.
    func listen() {
        #if os(iOS)
        guard let speechController else { return }
        let decision = speechController.speak(answerText: answerText)
        speechGate = speechController.gate
        if case .textOnly(let reason) = decision {
            message = reason
        }
        #else
        message = "Speech is not available here. Showing the answer as text."
        #endif
    }

    func stopListening() {
        #if os(iOS)
        speechController?.stop()
        if let speechController { speechGate = speechController.gate }
        #endif
    }

    /// Call whenever device state changes: disconnect or private-audio
    /// loss stops speech immediately; it never resumes by itself.
    func deviceChanged() {
        #if os(iOS)
        speechController?.reevaluate()
        if let speechController { speechGate = speechController.gate }
        #endif
    }

    static func describe(_ error: Error) -> String {
        guard let brokerError = error as? BrokerError else {
            return "The ask failed. Nothing was saved."
        }
        switch brokerError {
        case .invalidBaseURL, .insecureBaseURL:
            return "Broker address is not a valid HTTPS address. Fix it in Settings."
        case .consentMissingOrExpired:
            return "Cloud consent expired. Turn it on again for this send."
        case .deviceBlocked(let reason):
            return reason
        case .tokenUnavailable:
            return "No broker device token saved. Add one in Settings."
        case .transportFailed:
            return "Could not reach the broker. Check the connection and try again."
        case .httpStatus(let status):
            return "Broker refused the ask (status \(status))."
        case .responseTooLarge, .invalidResponse:
            return "Broker sent an unexpected response. Answer discarded."
        }
    }
}
