import Foundation

/// Background Bluetooth structure and its hard limits.
///
/// The app declares the `bluetooth-central` background mode and a
/// stable CoreBluetooth restore identifier so iOS can relaunch it for
/// a glasses reconnect event. That is the whole purpose. Background
/// operation must never become ambient capture:
///
/// - No capture, microphone, camera, or speech starts in the
///   background. Capture remains a deliberate glasses-control action
///   inside an authenticated session.
/// - A restored peripheral is unauthenticated. It is adopted only if
///   its identifier matches the stored paired record, and it grants
///   nothing until `reconnect()` re-runs mutual authentication and
///   the fingerprint check.
/// - Scanning stays filtered to the LensMate Link service UUID with
///   duplicates off, foreground or background; there is no
///   always-on discovery of other devices.
/// - If the owner force-quits the app, iOS does not relaunch it for
///   Bluetooth events; the UI must say reconnect needs the app open
///   rather than pretending otherwise.
///
/// Not device-verified: background relaunch, restoration timing, and
/// reconnect latency must be measured on a physical iPhone with real
/// glasses before any claim (docs/acceptance.md). If testing shows
/// foreground-only reconnect is enough, remove the background mode
/// and restore identifier together — do not request unused modes.
public enum BackgroundBLE {
    /// `UIBackgroundModes` value declared in Info.plist.
    public static let backgroundMode = "bluetooth-central"
    /// Stable restore identifier passed to `CBCentralManager`.
    /// Changing it orphans previously restored state; never reuse it
    /// for a different central.
    public static let restoreIdentifier =
        "tech.lensmate.companion.bluetooth-central"

    /// Adopt a restored peripheral only when it is exactly the stored
    /// paired peripheral. Anything else is ignored (and its connection
    /// cancelled by the link), never silently substituted.
    public static func mayAdoptRestoredPeripheral(
        restoredIdentifier: String,
        stored: PeripheralIdentifierRecord?
    ) -> Bool {
        guard let stored else { return false }
        return restoredIdentifier == stored.identifier
    }

    /// A restored or background-reconnected link is never an
    /// authenticated session and never authorises capture or speech.
    public static let restoredLinkRequiresFreshAuthentication = true
    public static let backgroundCaptureAllowed = false
}
