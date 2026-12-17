# LensMate native companion (iOS-first)

Swift package for the production phone companion. iOS-first because the
owner's phone is an iPhone; the core state machines are platform-neutral so
an Android companion can mirror them later without redesign.

**Honest boundary:** this is a scaffold with tested pure logic. It has not
been compiled in this repository's Linux CI (no Swift toolchain there), has
not run on a physical iPhone, and proves nothing about BLE, Keychain,
background Bluetooth, or OS audio routing yet. Those require a Mac/Xcode
build and device acceptance runs (`../../docs/acceptance.md`).

## Modules

| Module | Contents | Status |
| --- | --- | --- |
| `LensMateCore` | Device/link state machine, mute-refusal, encrypted-memory record + store boundary | Pure logic + XCTest |
| `LensMateAudio` | Private-audio fail-closed playback policy (never phone speaker) | Pure logic + XCTest |
| `LensMateBLE` | `GlassesLink` transport protocol + pairing security requirements | Interface only; CoreBluetooth implementation pending hardware |
| `LensMateSecurity` | Keychain store for memory key, pairing private key, broker token | Implemented against Security framework; not device-verified |

## Build and test (Mac)

```bash
cd mobile/ios
swift test
```

The SwiftUI app target is created in Xcode and depends on this package; see
[`App/README.md`](App/README.md) for the app structure, entitlements
(Bluetooth background mode), privacy manifest entries, and the rule that UI
copy contains no personal names.

## Production requirements carried from the PWA

- Pair/authenticate glasses over BLE (LE Secure Connections), reject
  unpaired/replayed senders, owner-confirmed numeric comparison.
- Receive deliberate captures with integrity checks and retry/resume.
- Broker requests only with per-send cloud consent; provider keys never in app.
- Encrypted memories with Keychain-held key; recall/search/edit/export/delete.
- Speech only via verified private route; disconnect stops speech → text.
- Physical mute mirrored truthfully; muted ask refused before capture.
- No capture light, no ambient capture, no person identification, no
  lie-detection claims — in UI copy or code.
