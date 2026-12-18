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
| `LensMateCore` | Device/link state machine, mute-refusal, encrypted-memory record + store boundary, memory completion structure (search/edit/export-with-warning/import/delete validation + caps), sealed media ingestion (media_metadata/media_chunk validation, bounded chunk reassembly, resume bitmap, SHA-256 release gate mirroring `protocol/src/reassembly.mjs`), Theme A design tokens + media/memory presentation constants, protocol constants mirror, frame codec (version-in-context, session/sequence/flag rules, strict handshake payload validation), replay sequence window | Pure logic + XCTest, pinned to shared vectors; non-handshake sealed-inner payload validators other than media not ported yet |
| `LensMateAudio` | Private-audio fail-closed playback policy (never phone speaker) | Pure logic + XCTest |
| `LensMateBLE` | `GlassesLink` transport protocol + `GlassesSessionAuthenticating` boundary, GATT profile + fragment layer mirror (`GATTProfile.swift`), CoreBluetooth central structure (`CoreBluetoothGlassesLink.swift`); design in `../../docs/ble-gatt.md` | Pure fragment logic + XCTest; central not compiled/device-verified, pair/reconnect fail closed without an injected authenticator, disconnect invalidates the session, forget deletes pairing material |
| `LensMateBroker` | Broker client boundary: per-send consent gate, mute/device refusal before token or network, HTTPS-only `URLSession` skeleton, typed secret-free errors | Skeleton + XCTest with stub transport; endpoint/JSON contract confirmed against `broker/src/`; not compiled or run live |
| `LensMateSecurity` | Keychain store; CryptoKit AES-GCM memory cipher; `EncryptedMemoryStore` (ciphertext-only file persistence with complete file protection, search/edit/export-with-acknowledgement/import/delete, fail-closed on tampered records, no plaintext fallback); protocol v2 session layer: Ed25519 identity (`Curve25519.Signing`, seed in Keychain), X25519 ephemeral agreement, HKDF-SHA256 directional AES-256-GCM sealed frames, signed-ephemeral mutual-auth handshake, pairing code, replay protection, `LensMateSessionAuthenticator` driving hello/pairing/auth/sealed `session_ready` over `GlassesLink` | Implemented against Security/CryptoKit + XCTest vectors generated from the JS protocol reference; not compiled in Linux CI, not device-verified |

Shared protocol vectors live in
`Tests/LensMateCoreTests/Resources/protocol-vectors.json` (constants +
frame hex) and `session-vectors.json` (deterministic identity/
ephemeral/transcript/signature/pairing-code/sealed-frame vectors),
generated from `protocol/constants.json`, `protocol/src/codec.mjs`,
`session.mjs`, and `wire.mjs` — see
`Scripts/generate-session-vectors.mjs`. Regenerate the fixtures on
any protocol change; never hand-edit their hex. The session layer
above is implemented and vector-pinned, and sealed media
reassembly/resume plus the encrypted-memory completion structure
are now implemented in pure logic with XCTest suites, but a parsed
header alone is still unvalidated wire data, the remaining
non-handshake sealed-inner payload validators are not ported yet,
and nothing here has compiled or run on a device.

## Build and test (Mac)

```bash
cd mobile/ios
swift build   # type-checks the core libraries and the App/ SwiftUI sources
swift test
xcodegen generate && open LensMate.xcodeproj   # installable iOS app
```

The SwiftUI app target lives in [`App/`](App/README.md) (Home, Ask,
Memories, Device, Settings; Theme A; fail-closed states) as a
`LensMateApp` executable target in this package plus an XcodeGen spec
(`project.yml`) for the signed iOS app. Structure, entitlements,
privacy manifest, build/signing steps, and the not-wired-yet list
(capture into Ask, speech/route detection, persistent peripheral ID,
app icon) are in [`../../docs/ios-app-target.md`](../../docs/ios-app-target.md).
UI copy contains no personal names. The app has not been compiled or
run anywhere yet — first verification is the Mac build above.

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
