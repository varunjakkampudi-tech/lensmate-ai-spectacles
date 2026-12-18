# iOS app target

The SwiftUI companion app lives in `mobile/ios/App/` on top of the Swift
package boundaries (`LensMateCore`, `LensMateBLE`, `LensMateBroker`,
`LensMateSecurity`, `LensMateAudio`). Views hold no business rules; view
models call the boundaries and surface every refusal as plain language.

**Honest status: not compiled, not run, not device-verified.** This
repository's CI is Linux with no Swift toolchain. Nothing below proves
BLE pairing, Keychain behaviour, background Bluetooth, or audio routing.
First verification is on a Mac, then on a physical iPhone with glasses
(`docs/acceptance.md`).

## Structure

```text
mobile/ios/
  Package.swift          core libraries + LensMateApp executable target
  project.yml            XcodeGen spec for the installable iOS app
  App/
    LensMateApp.swift    @main SwiftUI entry
    AppDependencies.swift  composition root (lazy, fail-closed factories)
    Theme.swift          Theme A tokens -> SwiftUI Color, one place only
    ViewModels/          AppModel (device), Ask, Memories, Settings
    Views/               Root (5 tabs), Home, Ask, Memories, Device,
                         Settings, shared ruled-section components
    Info.plist           Bluetooth usage string; no camera/mic strings
    LensMate.entitlements  complete file protection; notes inline
    PrivacyInfo.xcprivacy  no tracking; UserDefaults reason declared
    Assets.xcassets/     accent colour (Theme A teal); icon slots empty
```

Screens are Version 1 simple tasks only: Home (truthful status), Ask
(deliberate capture + per-send cloud consent + text answer), Memories
(encrypted save/recall/search/delete/warned export), Device
(scan/pair/reconnect/disconnect/forget), Settings (broker HTTPS address,
Keychain device token, privacy facts). No display, calls, messages,
social, shopping, or ambient features. No person's name in any UI copy
or placeholder.

## Fail-closed behaviour wired in the app layer

- Glasses link and encrypted store are created lazily (no Bluetooth
  prompt or Keychain access at launch). If either is unavailable, the
  screen refuses with a message — no fake success, no plaintext store.
- Pairing injects `LensMateSessionAuthenticator.production()`; without
  mutual authentication pairing refuses. The numeric comparison code is
  shown for owner confirmation; rejection pairs nothing.
- Ask refuses, in order, on: device block (unpaired/muted/disconnected),
  missing capture, empty question, consent off, broker unconfigured.
  Consent defaults off, is single-send, and resets after every attempt.
  There is no always-allow setting.
- Answers are always shown as text. `playbackDecision` gates speech to a
  verified private route; route detection is not wired yet, so the route
  is `.unknown` and answers stay text-only. The phone speaker is never a
  fallback, in code or copy.
- Broker token is entered in Settings, stored only in the Keychain
  (`SecretAccount.brokerDeviceToken`), never prefilled or logged. The
  broker address must be HTTPS; plain HTTP is refused. Provider keys
  never reach the phone.
- Memory export requires acknowledging the plain-text warning first;
  delete requires confirmation. Recall decrypts only on explicit tap.

## Build on a Mac

Type-check everything and run the core tests without a simulator:

```bash
cd mobile/ios
swift build
swift test
```

App code uses cross-platform SwiftUI only (no UIKit, no iOS-only
modifiers) so the macOS `LensMateApp` executable target builds. If a
future change breaks that, remove the `LensMateApp` product/target from
`Package.swift`; the library tests are unaffected and the Xcode app
below still builds from the same sources.

Generate and run the installable app:

```bash
brew install xcodegen   # once
cd mobile/ios
xcodegen generate
open LensMate.xcodeproj
```

Then in Xcode: select the `LensMate` target, set your signing team
(never committed), confirm bundle identifier `tech.lensmate.companion`
(change it if your team requires another prefix — the Keychain service
name in `LensMateSecurity` is independent), and run on a physical iPhone.
The generated `.xcodeproj` is not committed; `project.yml` is the source
of truth. Regenerate after adding/removing app files.

## Entitlements and privacy notes

- `Info.plist`: `NSBluetoothAlwaysUsageDescription` only. No camera or
  microphone usage strings — the phone never captures; capture is
  deliberate and starts on the glasses. No `UIBackgroundModes` yet:
  add `bluetooth-central` (state restoration) only if device testing
  proves it is needed, and pass a restore identifier to
  `CoreBluetoothGlassesLink` in the same change.
- Entitlements: `com.apple.developer.default-data-protection` =
  `NSFileProtectionComplete`. No keychain access group (app-only default;
  items are `WhenUnlockedThisDeviceOnly`), no push, no app groups, no
  iCloud. Add an entitlement only with a feature that needs it.
- `PrivacyInfo.xcprivacy`: no tracking, no collected data types, one
  required-reason API (UserDefaults `CA92.1`, broker address only).
  Re-audit against the final binary and dependency manifests before any
  App Store submission; a consented ask to the owner's broker must be
  reflected in App Store Connect privacy answers.
- App icon slots are empty: generate the icon set from the PWA icon
  artwork (ink spectacles, deep-teal pupils, paper tile) before any
  TestFlight/App Store build. Xcode warns until then; local runs work.

## Not wired yet (do not claim otherwise)

- Media pipeline into Ask: `AskViewModel.captureJPEG` is set by nothing
  yet, so asks refuse with "No capture yet" until verified capture
  ingestion (sealed media reassembly in `LensMateCore`) is connected.
- Speech: no TTS engine and no audio-route detection. Answers are text
  until a verified private route is proven on a device.
- Persistent peripheral identifier: the link uses the in-memory store,
  so reconnect after relaunch needs a fresh scan.
- Background Bluetooth/state restoration, Live Activities, widgets,
  notifications: none, by design for Version 1.
- Localisation: English copy only; Telugu/Hindi need native review
  before shipping.

## Mac/device verification checklist

1. `swift build` and `swift test` pass; fix any Swift 5.9 warnings that
   are errors under stricter settings.
2. XcodeGen project builds signed for a physical iPhone; Bluetooth
   prompt appears on first scan, not at launch.
3. Pairing shows the numeric code; rejecting it pairs nothing; forget
   deletes pairing material and requires pairing again.
4. Muted glasses refuse an ask before capture; consent resets after
   every send attempt; HTTP broker address is refused.
5. Memories survive relaunch encrypted; export warns first; token is
   absent from logs, defaults, and the UI after saving.
6. VoiceOver reads every control and status as words; Dynamic Type at
   the largest size keeps all actions reachable; targets are 48pt.
