# iOS app target

The SwiftUI companion app lives in `mobile/ios/App/` on top of the Swift
package boundaries (`LensMateCore`, `LensMateBLE`, `LensMateBroker`,
`LensMateSecurity`, `LensMateAudio`). Views hold no business rules; view
models call the boundaries and surface every refusal as plain language.

**CI status:** the macOS workflow builds and tests the Swift package and
generates/builds the unsigned iOS app for Simulator. A green workflow
proves compilation only; it does not prove BLE pairing, Keychain behaviour,
background Bluetooth, or audio routing. Those still require a physical
iPhone and glasses (`docs/acceptance.md`).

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
    Info.plist           Bluetooth + deliberate-camera strings; bluetooth-central
    LensMate.entitlements  complete file protection; notes inline
    PrivacyInfo.xcprivacy  no tracking; UserDefaults reason declared
    Assets.xcassets/     accent colour (Theme A teal); icon slots empty
```

Screens are Version 1 simple tasks only: Home (truthful status), Ask
(deliberate capture + per-send cloud consent + text answer + private
Listen), Memories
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
  missing capture, empty question, consent off or bound to a different
  capture/question, broker unconfigured. Consent defaults off, is
  single-send, is bound to the exact capture + question, and resets
  after every attempt or capture change. There is no always-allow.
  Capture sources are deliberate and labelled truthfully: verified
  glasses capture (sealed-media path only), one photo chosen in the
  system picker, or one photo taken with the phone camera
  (`AskCapture`, `CapturePicker.swift`). Phone photos are re-encoded
  to JPEG (EXIF/location stripped), size-capped, and bypass no gate —
  pairing and physical mute are still checked before sending. The
  glasses-capture attach point exists
  (`attachVerifiedGlassesCapture`); feeding it from live sealed-media
  reassembly still needs the bench link.
- Answers are always shown as text. Speech is owner-started
  (Listen privately) through `PrivateSpeechController` (iOS
  `AVSpeechSynthesizer`) only when `AVAudioSession` route detection
  verifies a private accessory (wired/Bluetooth headphones) and
  `playbackDecision` approves. Route loss, disconnect, interruption,
  or media-services reset stops speech immediately; it never resumes
  by itself and never falls back to the phone speaker (no speaker
  override anywhere). The glasses BLE speaker is not an
  `AVAudioSession` port, so detection can never claim the glasses
  route; glasses answer audio remains sealed BLE frames under the
  link layer. Not device-verified yet.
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

App code uses cross-platform SwiftUI with iOS-only pieces
(camera picker, `AVAudioSession`/`AVSpeechSynthesizer`) behind
`#if os(iOS)` so the macOS `LensMateApp` executable target builds. If a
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

- `Info.plist`: Bluetooth and camera usage strings. Camera is for the
  one deliberate phone photo in Ask only (image only); there is no
  microphone string (the phone never records audio) and no
  photo-library string (the system picker is out of process).
  `UIBackgroundModes` declares `bluetooth-central` with the stable
  restore identifier in `BackgroundBLE.swift`: restoration/reconnect
  events for the paired glasses only, no background capture/mic/
  speech, restored link unauthenticated until mutual auth re-runs,
  restored peripheral adopted only if it matches the stored record.
  If device testing shows foreground-only reconnect is enough, remove
  mode + restore identifier together.
- Entitlements: `com.apple.developer.default-data-protection` =
  `NSFileProtectionComplete`. No keychain access group (app-only default;
  items are `WhenUnlockedThisDeviceOnly`), no push, no app groups, no
  iCloud. Add an entitlement only with a feature that needs it.
- `PrivacyInfo.xcprivacy`: no tracking, no collected data types, one
  required-reason API (UserDefaults `CA92.1`: broker address and the
  opaque paired-peripheral identifier record, neither a secret).
  Re-audit against the final binary and dependency manifests before any
  App Store submission; a consented ask to the owner's broker must be
  reflected in App Store Connect privacy answers.
- App icon slots are empty: generate the icon set from the PWA icon
  artwork (ink spectacles, deep-teal pupils, paper tile) before any
  TestFlight/App Store build. Xcode warns until then; local runs work.

## Structure landed, proof still owed (do not claim otherwise)

- Capture into Ask: picker/camera/glasses-attach structure, consent
  binding, and pure-logic XCTest are in. Live sealed-media feeding,
  picker/camera behaviour, and EXIF stripping are not device-proven.
- Speech: TTS + `AVAudioSession` private-route detection + stop on
  disconnect/route loss/interruption are structured and gate-tested
  in pure logic. Actual routing (especially Bluetooth HFP vs car
  kits, and mid-sentence disconnect) must pass the private-audio
  acceptance check on a physical iPhone; any phone-speaker leak
  fails and speech stays text-only until fixed.
- Persistent peripheral identifier: UserDefaults store bound to the
  paired identity fingerprint, no silent replacement (different
  glasses require forget first), corrupt record never silently
  overwritten, reconnect fingerprint mismatch fails closed.
  Relaunch/background reconnect still needs device proof.
- Background Bluetooth: mode + restore identifier + adoption policy
  are in; relaunch/restoration timing is unmeasured. Live
  Activities, widgets, notifications: none, by design for Version 1.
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
