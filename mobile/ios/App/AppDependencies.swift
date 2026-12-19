import Foundation
import LensMateAudio
import LensMateBLE
import LensMateBroker
import LensMateCore
import LensMateSecurity

/// Composition root: the only place concrete boundary implementations are
/// chosen. Everything is a factory or an optional so missing hardware,
/// storage, or configuration surfaces as a visible fail-closed state in
/// the UI — never a crash, a fake success, or a silent fallback.
///
/// Factories are lazy on purpose: creating the CoreBluetooth central
/// triggers the Bluetooth permission prompt, and opening the encrypted
/// store touches the Keychain. Neither may happen at app launch.
struct AppDependencies {
    /// Creates the glasses link on first use. Nil means no link is
    /// available (for example in previews); device actions then refuse.
    var makeLink: () -> (any GlassesLink)?
    /// Opens the encrypted memory store on first use. Nil means storage
    /// is unavailable; memories then refuse instead of using plaintext.
    var makeMemoryStore: () -> (any MemoryStore)?
    var keychain: KeychainStore
    /// Current audio route from the live AVAudioSession on iOS
    /// (`PrivateSpeechController.currentRoute()`), `.unknown`
    /// elsewhere. The classifier can only verify a private accessory;
    /// it can never report the glasses BLE route or the phone speaker
    /// as speakable. Not device-verified yet.
    var audioRoute: @MainActor @Sendable () -> AudioRoute

    static let brokerURLDefaultsKey = "brokerBaseURL"

    /// A broker client only when an HTTPS base URL is configured in
    /// Settings. The device token is read from the Keychain per send by
    /// the client; it is never held by a view model.
    func makeBrokerClient() -> (any BrokerClient)? {
        guard let text = UserDefaults.standard.string(forKey: Self.brokerURLDefaultsKey),
              let url = URL(string: text),
              url.scheme == "https"
        else { return nil }
        return URLSessionBrokerClient(
            baseURL: url,
            tokenProvider: KeychainBrokerTokenProvider(store: keychain)
        )
    }

    static func production() -> AppDependencies {
        AppDependencies(
            makeLink: {
                // Session authenticator injected: pairing/reconnect fail
                // closed without mutual authentication. The peripheral
                // identifier persists in UserDefaults bound to the
                // paired fingerprint (no silent replacement), and the
                // restore identifier + bluetooth-central background
                // mode enable state restoration. A restored link is
                // unauthenticated until reconnect re-runs mutual auth.
                CoreBluetoothGlassesLink(
                    authenticator: LensMateSessionAuthenticator.production(),
                    identifierStore: UserDefaultsPeripheralIdentifierStore(),
                    restoreIdentifier: BackgroundBLE.restoreIdentifier
                )
            },
            makeMemoryStore: { try? EncryptedMemoryStore.production() },
            keychain: KeychainStore(),
            audioRoute: {
                #if os(iOS)
                PrivateSpeechController.currentRoute()
                #else
                AudioRoute.unknown
                #endif
            }
        )
    }
}
