import Foundation
import LensMateAudio
import LensMateBroker
import LensMateCore

/// One deliberate ask: question + capture from the glasses, sent only
/// with per-send cloud consent.
///
/// Fail-closed order, mirroring the broker boundary: device state
/// (including physical mute) first, then capture presence, then
/// consent, then broker configuration. Consent defaults off, is created
/// fresh for a single send, and is reset after every attempt — there is
/// deliberately no "always allow".
///
/// The answer is always shown as text. Speech may only use a verified
/// private route (`playbackDecision`); until route detection and a
/// speech engine are wired and device-proven, the route is unknown and
/// the answer stays text. The phone speaker is never a fallback.
@MainActor
final class AskViewModel: ObservableObject {
    @Published var question = ""
    @Published var consentGranted = false
    @Published private(set) var answerText = ""
    @Published private(set) var message = ""
    @Published private(set) var isSending = false
    /// JPEG of the deliberate capture, set by the media pipeline when a
    /// verified capture arrives from the glasses. Nil until then, and
    /// an ask without a capture is refused (the broker requires one).
    @Published var captureJPEG: Data?

    private let app: AppModel
    private let dependencies: AppDependencies

    init(app: AppModel, dependencies: AppDependencies) {
        self.app = app
        self.dependencies = dependencies
    }

    /// Why sending is refused right now, or nil when it may proceed.
    var blockReason: String? {
        if let reason = app.device.askBlockReason { return reason }
        if captureJPEG == nil {
            return "No capture yet. Use the glasses control to capture, then ask."
        }
        if question.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Type a question first."
        }
        if !consentGranted {
            return "Cloud consent is off. Turn it on for this send only."
        }
        if dependencies.makeBrokerClient() == nil {
            return "Broker is not configured. Add its HTTPS address in Settings."
        }
        return nil
    }

    var canSend: Bool { blockReason == nil && !isSending }

    /// Plain-language private-audio state for the current answer.
    var audioStatus: String {
        switch playbackDecision(device: app.device, currentRoute: dependencies.audioRoute()) {
        case .speak:
            return "Private audio route verified. Answer shown as text."
        case .textOnly(let reason):
            return reason
        }
    }

    func send() async {
        guard !isSending else { return }
        if let reason = blockReason {
            message = reason
            return
        }
        guard let broker = dependencies.makeBrokerClient(), let captureJPEG else {
            message = "Ask refused. Check Settings and try again."
            return
        }
        isSending = true
        defer {
            isSending = false
            consentGranted = false
        }
        do {
            let response = try await broker.ask(
                BrokerAskRequest(question: question, imageJPEG: captureJPEG),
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
