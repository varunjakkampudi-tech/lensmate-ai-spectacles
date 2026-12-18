import Foundation
import LensMateBLE
import LensMateCore

/// Shared device state and glasses-link actions (Home and Device tabs).
///
/// The link is created lazily on the first device action so the
/// Bluetooth permission prompt never appears at launch. Every failure
/// lands in `message` as plain language and leaves `device` in its last
/// truthful state — the UI never shows a paired/connected state the
/// link did not report.
@MainActor
final class AppModel: ObservableObject {
    @Published private(set) var device = DeviceState()
    @Published private(set) var discovered: [DiscoveredGlasses] = []
    @Published private(set) var isBusy = false
    @Published var message = ""
    /// Numeric comparison prompt awaiting the owner's decision.
    @Published private(set) var pendingPairingPrompt: PairingConfirmationPrompt?
    var pendingPairingCode: String? { pendingPairingPrompt?.code }

    let dependencies: AppDependencies
    private var link: (any GlassesLink)?
    private var pairingContinuation: CheckedContinuation<PairingOwnerDecision, Never>?

    init(dependencies: AppDependencies) {
        self.dependencies = dependencies
    }

    var linkDescription: String {
        switch device.link {
        case .unpaired: return "Not paired"
        case .pairing: return "Pairing"
        case .paired: return "Paired and connected"
        case .disconnected: return "Paired, disconnected"
        case .error: return "Link error"
        }
    }

    private func requireLink() -> (any GlassesLink)? {
        if let link { return link }
        link = dependencies.makeLink()
        if link == nil {
            message = "Glasses link is unavailable on this device."
        }
        return link
    }

    func refresh() async {
        guard let link else { return }
        device = await link.state
    }

    func scan() async {
        guard let link = requireLink(), !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            discovered = try await link.scan(timeout: 15)
            message = discovered.isEmpty
                ? "No glasses found. Make sure the glasses are on and nearby."
                : "Choose your glasses to pair."
        } catch {
            message = Self.describe(error)
        }
        await refresh()
    }

    func pair(_ item: DiscoveredGlasses) async {
        guard let link = requireLink(), !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            device = try await link.pair(item) { prompt in
                await self.requestPairingConfirmation(prompt: prompt)
            }
            discovered = []
            message = "Glasses paired."
        } catch {
            message = Self.describe(error)
        }
        await refresh()
    }

    func reconnect() async {
        guard let link = requireLink(), !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            device = try await link.reconnect()
            message = "Glasses reconnected."
        } catch {
            message = Self.describe(error)
        }
        await refresh()
    }

    func disconnect() async {
        guard let link = requireLink(), !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        await link.disconnect()
        message = "Disconnected. Capture and private audio are stopped."
        await refresh()
    }

    /// Forget bonding and pairing keys. The view confirms first; this is
    /// irreversible without pairing again.
    func forget() async {
        guard let link = requireLink(), !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            try await link.forget()
            device = DeviceState()
            discovered = []
            message = "Glasses forgotten. Pair again to use them."
        } catch {
            message = Self.describe(error)
        }
        await refresh()
    }

    // MARK: Pairing confirmation (numeric comparison)

    private func requestPairingConfirmation(
        prompt: PairingConfirmationPrompt
    ) async -> PairingOwnerDecision {
        await withCheckedContinuation { continuation in
            pendingPairingPrompt = prompt
            pairingContinuation = continuation
        }
    }

    func resolvePairingConfirmation(_ decision: PairingOwnerDecision) {
        pendingPairingPrompt = nil
        pairingContinuation?.resume(returning: decision)
        pairingContinuation = nil
    }

    static func describe(_ error: Error) -> String {
        guard let linkError = error as? GlassesLinkError else {
            return "Something went wrong with the glasses link. Try again."
        }
        switch linkError {
        case .bluetoothUnavailable:
            return "Bluetooth is off or not allowed. Turn it on and allow access in Settings."
        case .pairingRejected:
            return "Pairing was rejected. Nothing was paired."
        case .fingerprintMismatch:
            return "The glasses identity did not match. Pairing stopped for safety."
        case .authenticationFailed:
            return "The glasses could not be authenticated. Pairing stopped."
        case .disconnected:
            return "The glasses disconnected."
        case .notPaired:
            return "Glasses are not paired. Pair first."
        case .timeout:
            return "The glasses did not respond in time. Try again nearby."
        case .sessionLayerUnavailable:
            return "Secure session is unavailable, so pairing is refused."
        case .protocolViolation:
            return "The glasses sent unexpected data. Connection stopped for safety."
        }
    }
}
