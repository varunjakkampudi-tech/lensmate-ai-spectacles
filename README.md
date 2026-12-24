# LensMate AI Spectacles

[![CI](https://github.com/varunjakkampudi-tech/lensmate-ai-spectacles/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/varunjakkampudi-tech/lensmate-ai-spectacles/actions/workflows/ci.yml)
![Status](https://img.shields.io/badge/status-software%20foundation%20complete-blue)
![Deployment readiness](https://img.shields.io/badge/deployment%20readiness-55%25%20physical-orange)
![License](https://img.shields.io/badge/license-proprietary-lightgrey)

LensMate is being built so you can wear the glasses, ask about what you are looking at, and hear the answer privately in your ear. If something matters, say “remember this” and ask for the photo or note later.

> **Current state: pre-hardware prototype.** The software foundation is complete and CI-verified, but no physical spectacles have been built or tested yet. In the live companion preview, the glasses link, battery, microphone mute and private-audio route are simulated. Private spoken answers, the physical power-cutting microphone mute and live glasses audio routing are therefore design requirements and software behaviours, not yet proven on real glasses.

![LensMate architecture](docs/assets/architecture.svg)

## What LensMate is designed to do

1. Ask about what you see and, once the physical glasses and private audio route are validated, hear a private spoken answer through the glasses.
2. Read a sign or explain a page.
3. Take high-quality photos on command (short video is a bench-phase goal; no video encoder is verified yet).
4. Say “remember this” to save a photo or note, then recall it later.
5. Ask whether an approaching bus is yours when route and location data are reliable.
6. With consent, check something you heard against reliable cited sources.
7. Start a deliberate voice call and talk with the AI naturally, including interrupting mid-answer, with optional one-photo context (design and pre-hardware implementation: `docs/voice-call.md`; live provider call not yet enabled or device-proven).

LensMate does not claim to detect lying, identify people, or record always-on. The owner controls what it captures, saves, or sends to the cloud.

![LensMate ask flow](docs/assets/ask-flow.svg)

## Target architecture

The diagrams below show the intended end-to-end design. The phone-to-broker and glasses-to-phone paths are implemented and tested in software/simulation; the broker is not yet deployed to a live HTTPS host, and the physical glasses link and private audio route are not yet device-proven.

```mermaid
flowchart LR
    G[AI spectacles<br/>camera, mic, speaker, controls] -->|authenticated protocol| P[Phone companion<br/>consent + encrypted memory]
    P -->|HTTPS + device token| B[AI broker<br/>quota, spend cap, redacted logs]
    B -->|vision request| A[OpenRouter<br/>openai/gpt-4o-mini]
    A --> B --> P -->|private audio only| G
```

```mermaid
flowchart TD
    A[Deliberate press] --> B{Mic muted?}
    B -->|Yes| C[Refuse before capture]
    B -->|No| D[Capture photo + question]
    D --> E{Cloud consent?}
    E -->|No| F[Keep local / mock answer]
    E -->|Yes| G[Resize cloud copy to 1280px]
    G --> H[Broker + vision model]
    H --> I{Private audio connected?}
    I -->|Yes| J[Speak through glasses]
    I -->|No| K[Show text only]
```

## Privacy and safety rules

These are non-negotiable product requirements. Software and simulation enforce the fail-closed behaviour where they can; physical mute and live private-audio behaviour still require hardware acceptance testing.

- Deliberate capture only; no always-on or background recording.
- No capture light.
- A physical microphone mute that cuts microphone power is required in the hardware design; it is not built or continuity-tested yet.
- Private glasses audio only. In software/simulation, disconnect stops speech or switches to text and never falls back to the phone speaker; live routing through real glasses remains to be proven.
- Encrypted phone storage for saved photos, videos, and notes.
- Cloud copies are resized and re-encoded, stripping camera metadata.
- No face recognition, person identification, voice identification, or lie-detection claims.
- Provider credentials stay on the broker server, never in glasses or the phone app.

## Repository map

| Path | Purpose |
| --- | --- |
| `firmware/` | ESP32-S3 glasses firmware and host tests |
| `mobile/` | Phone companion PWA and native-companion boundary |
| `broker/` | Authenticated AI relay, quota/spend controls, deployment artifacts |
| `protocol/` | Versioned binary glasses-to-phone protocol |
| `hardware/` | Bill of materials, wiring, frame and test evidence |
| `prototype/` | Privacy-state software prototype |
| `docs/` | Product, architecture, security, testing, acceptance and roadmap |

## Verified status

**Pre-hardware software readiness: 100% (engineering foundation; not a production release). Full physical-product readiness: 55%.** Verified 2026-12-20: 353/353 software tests, CI green on develop (software, firmware host, ESP-IDF compile, broker Docker image, iOS package tests + unsigned Simulator build/launch screenshot). Production pairing digit speech assets (zero–nine PCM, SHA-256 manifest, embedded in firmware) are committed; mobile screenshots manually reviewed at 320/360/390/430/768 px (docs/screenshot-review.md); broker production preflight/operations tooling added. Native iOS home screenshot gate closed 2026-12-20: pixel-inspected CI Simulator capture confirms no tab-bar overlap and no dark/black letterbox regions (docs/screenshot-review.md). Pre-hardware software is complete: CI captures and pixel-gates all five native tabs plus largest accessibility Dynamic Type, and smoke-tests the production broker container (health/ready/usage). Live broker HTTPS hosting and physical-device/hardware acceptance are deployment/hardware gates, not pre-hardware software work. Digit intelligibility/volume, physical pairing, camera/audio/mute behavior, power/thermal/fit and acceptance require hardware and remain unverified. Live companion preview: https://lensmate.tech/ (glasses link simulated there).

| Area | Status |
| --- | --- |
| Product, privacy rules, architecture, BOM | Complete |
| Glasses-to-phone protocol | Protocol v2 wired in firmware + iOS authenticator structure: radio→codec→JSON validation→mutual auth→sealed session, session_ready only after sealed proof; bench/device pending |
| AI broker | Implemented and hardened; ops tooling and TLS runbook; production Docker image builds in CI; production preflight/operations tooling added; live HTTPS hosting is the external deployment gate |
| Real OpenRouter vision answer | Verified with `openai/gpt-4o-mini` |
| Phone companion | PWA Chromium E2E/a11y and responsive layout checks run in CI (320–768 px); Swift package tests and unsigned iOS Simulator build run in CI; mobile screenshots manually reviewed; native home screenshot gate closed (pixel-inspected, no overlap or dark regions); all native tabs + accessibility Dynamic Type captured/pixel-gated in CI; on-device integration is a hardware gate |
| Firmware | ESP-IDF compile verified in CI incl. libsodium; protocol layer + request/media payload assembly (sealed ask/photo, whole-verified private answer playback), identity provisioning, digit-prompt gate, Opus codec structure (fail-closed, PCM/WAV fallback, no vendored codec) and pairing gesture/digit-asset pipeline and pairing-flow coordinator wired in app_main fail-closed (phone-confirmation signal (type 20) wired fail-closed, production digit speech assets embedded with SHA-256 manifest and fail-closed digest validation; speaker intelligibility/volume pending hardware); not flashed or device-proven |
| Physical spectacles | Not built yet |
| Broker deployment | Not deployed yet |
| Native companion | iOS Swift package + SwiftUI app target (Theme A, XcodeGen); package tests and unsigned Simulator build verified in CI; native home screenshot gate closed; all native tabs + accessibility Dynamic Type captured/pixel-gated in CI; device/hardware integration pending hardware |
| Physical acceptance | Pending hardware |

Verification at the current software milestone:

- JavaScript suite: 353 tests, all passing locally and in CI. GitHub CI runs the real-browser suite and captures PWA screenshots at 320, 360, 390, 430 and 768 CSS px.
- Firmware host suite passes: 7,190 main checks, 391 protocol, 35,242 JSON-validation (35,000 fuzz), 206 boundary, 248 media-transfer, 209 provisioning/digit-prompt, 238 audio-codec/pairing-gesture/digit-assets, 99 pairing-flow wiring, 160 media-negotiation, 104 crypto-vector and 1,494 protocol-layer checks, 0 failures.
- Repository secret/format, syntax and protocol-drift checks pass.
- Current `develop` CI additionally builds/tests the iOS package and unsigned Simulator app, builds the broker Docker image, and compiles firmware with ESP-IDF; verify the latest run before promotion.

## Run checks

```bash
npm run check
npm run test:firmware
```

## Documentation

- [Product](docs/product.md)
- [Architecture](docs/architecture.md)
- [Hardware](docs/hardware.md)
- [Security](docs/security.md)
- [Testing](docs/testing.md)
- [Acceptance](docs/acceptance.md)
- [BLE GATT](docs/ble-gatt.md)
- [Audio pipeline](docs/audio-pipeline.md)
- [Roadmap](docs/roadmap.md)
- [Internal audit 2026-12-18](docs/internal-audit-2026-12-18.md)
- [Hardware purchase pack](hardware/purchase-pack.md)
- [Opus backend](docs/opus-backend.md)
- [Pairing UX decisions D1–D5](docs/pairing-ux.md)
- [Media negotiation](docs/media-negotiation.md)
- [Digit assets pipeline](docs/digit-assets-pipeline.md)
- [iOS app target](docs/ios-app-target.md)
- [Release checklist](docs/release-checklist.md)
- [Release notes v0.2.0-internal (proposal)](docs/release-notes-v0.2.0-internal.md)

## Branch and release rule

- Only two branches: `main` and `develop`.
- Work directly on `develop`.
- `main` is production/deployment only and is synced with ready work.
- Deploy only from `main`.
- `main` is protected with required CI checks.

## License

Proprietary. All rights reserved. See [LICENSE](LICENSE).
