# LensMate design theme

## Selected theme: A — Swiss instrument

Selected by the owner on 2026-12-18 from six generated options (three
Muse, three ChatGPT). Applied to every companion screen without further
approval, per the UI theme selection rule.

- Warm off-white paper background (`#f7f4ee`), near-black ink (`#16181a`)
- One restrained deep-teal accent (`#0b5e57`); no other accent colour
- Hairline dividers (`#ddd6c9`), ruled sections instead of floating cards,
  small 6px radii, no shadows
- Small-caps labels (uppercase, tracked, muted), precise grid
- SF-like system typography; tabular numerals for battery/status values
- Flat solid colours only: **no gradients, glassmorphism, purple, or glow**
- Fields use the warm surface (`#fffdf8`), never pure white; status pills
  use the same 6px radius as every other control (no 999px capsules)
- Banners, error summaries, answers, and results are ruled sections
  (hairline top/bottom + 3px left rule), never boxed cards
- Switches are drawn in-theme (52×32px, 6px radius, teal when on) instead
  of native checkboxes; the 48px row keeps the touch target
- Danger (`#9c2b2b` / tint `#f9ece7`) and warn (`#7a5200` / tint
  `#f6ead0`) are **semantic exceptions only** — errors, destructive
  actions, and caution states. They are not accents and never decorate;
  deep teal stays the sole accent colour. Both pairs pass WCAG AA on
  their tints (asserted in `accessibility.test.mjs`)
- Human-crafted, shipped-app look; nothing that reads as AI-generated

## Where it lives

- Phone companion PWA: `mobile/prototype-pwa/styles.css` (custom
  properties are the single source of truth), `index.html` theme colour,
  `manifest.webmanifest`, and the generated icons (ink spectacles glyph,
  deep-teal pupils, paper tile — `tools/generate-icons.mjs`).
- iOS: `mobile/ios/Sources/LensMateCore/DesignTokens.swift` mirrors the
  PWA tokens exactly; the SwiftUI app target maps them to `Color` in one
  place. Not compiled or device-verified yet.

## Accessibility floor

Every text pair passes WCAG AA (>= 4.5:1); muted and accent text pass
>= 7:1 on paper and surface. `mobile/prototype-pwa/accessibility.test.mjs`
asserts the contrast pairs and bans gradients/backdrop blur in CSS.
Focus rings, 48px targets, reduced-motion, and forced-colours behaviour
are unchanged by the theme.

## Product rules the theme must never soften

Deliberate capture only, no capture light, physical mic mute, private
audio fail-closed (never the phone speaker), simulated states labelled
simulated, and no person's name in any UI copy or placeholder.
