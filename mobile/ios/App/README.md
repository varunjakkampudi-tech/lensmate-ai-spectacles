# LensMate iOS app target

SwiftUI app (iOS 17+) over the package in `../`. Full structure,
build steps, entitlements/privacy notes, fail-closed behaviour, and
the not-wired-yet list: [`../../../docs/ios-app-target.md`](../../../docs/ios-app-target.md).

```bash
cd mobile/ios
swift build && swift test   # Mac: type-check app + core tests
xcodegen generate           # Mac: generate LensMate.xcodeproj from project.yml
open LensMate.xcodeproj     # set signing team, run on a physical iPhone
```

- Screens: Home, Ask, Memories, Device, Settings — Version 1 simple
  tasks only. No display, calls, messages, social, shopping, or
  ambient features.
- Theme A — Swiss instrument (owner-selected 2026-12-18; see
  `docs/design-theme.md`): warm off-white paper, near-black ink, one
  deep-teal accent, hairline dividers, small-caps labels, SF
  typography. Flat colours only — no gradients, glassmorphism, purple,
  or glow. `Theme.swift` is the only place tokens become `Color`;
  never hard-code hex in views.
- No personal names anywhere in UI, placeholders, or examples.
- Muted, disconnected, unpaired, and text-only are first-class visible
  states. Nothing is simulated or filled in. Answers never play on the
  phone speaker; until a private route is device-proven they are text.
- Accessibility: VoiceOver labels on every control, status as words
  (never colour-only), Dynamic Type, 48pt targets.
- Not compiled or device-verified yet (no Swift toolchain in CI here).
