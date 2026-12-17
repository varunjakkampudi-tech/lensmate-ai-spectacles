# LensMate iOS app target (to create in Xcode)

Create an iOS 17+ SwiftUI app target named `LensMate` that depends on the
Swift package in `../`. This directory intentionally contains no generated
Xcode project: project files are created and signed on the owner's Mac.

## Screens (Version 1 simple tasks only)

1. **Glasses** — pairing, link/battery/mute status, forget device.
2. **Ask** — deliberate ask state, answer text, private-audio status.
3. **Memories** — encrypted save/recall/search/edit/export/delete.
4. **Settings** — broker URL + device token (Keychain), cloud-consent
   default off, diagnostics export with redaction.

No display, calls, messages, social, shopping, or ambient features.

## Entitlements and privacy

- `NSBluetoothAlwaysUsageDescription`: explain glasses pairing in plain words.
- Background mode: `bluetooth-central` (state restoration) — only if device
  testing proves it is needed; do not request unused modes.
- Privacy manifest: declare no tracking, no data collection beyond
  owner-consented broker requests; required-reason APIs listed honestly.
- File protection: `NSFileProtectionComplete` for memory records.
- Keychain access group: app-only; `WhenUnlockedThisDeviceOnly` items.

## UI rules

- No personal names anywhere in UI, placeholders, or examples.
- Simulated states must be labelled simulated until hardware is paired.
- Muted, disconnected, and text-only states are first-class, visible states —
  never hidden behind a spinner.
- Accessibility: VoiceOver labels on every control, Dynamic Type, 44pt
  targets, no colour-only status.
