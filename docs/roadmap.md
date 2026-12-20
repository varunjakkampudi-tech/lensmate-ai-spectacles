# Roadmap

Current checkpoint: **Pre-hardware software readiness: 100% (not a production release); full physical-product readiness: 55%.** Live preview: https://lensmate.tech/
Theme A — Swiss instrument is applied across the PWA and iOS structure.
Internal software/firmware structure is complete without hardware: all six
gaps in `docs/internal-audit-2026-12-18.md` are structure-closed (pairing
confirmation sender, media caps on the wire, iOS capture/TTS/route/store/
background-BLE structure, persisted pairing failure count, compile-guarded
libopus adapter, broker container simulation). CI now covers JavaScript/browser tests and PWA responsive screenshots (320, 360, 390, 430, 768 CSS px), Swift package tests plus an unsigned iOS Simulator build, production broker Docker image build, firmware host checks and ESP-IDF compilation. Local browser E2E may skip without a Chromium binary. New mobile screenshot review found and fixed cramped quick actions at 320 px by stacking them. Pre-hardware software readiness 100% (2026-12-20): production digit speech assets embedded with digest manifest, mobile screenshots manually reviewed at 320/360/390/430/768px (docs/screenshot-review.md; native home screenshot gate closed — pixel-inspected CI capture, no tab-bar overlap or dark/black regions), broker production preflight + operations validator. Pre-hardware software complete 2026-12-20: all five native tabs and largest accessibility Dynamic Type are CI-captured and pixel-gated; production broker container is CI smoke-tested (health/ready/usage). Live broker HTTPS hosting, real transit data and physical acceptance are external deployment/hardware gates. Do not describe the project as production-ready; no glasses exist and hardware purchase remains deferred until total/destination are confirmed and payment approved.

## Phase 0 — Foundation

- [x] Define the simple Version 1 tasks and privacy rules.
- [x] Define glasses, phone, broker, and protocol boundaries.
- [x] Accept the balanced Version 1 budget direction.
- [x] Prepare exact bench bill of materials with live India prices and availability.
- [x] Accept the exact parts list; defer payment until the software prototype gate passes.
- [x] Build the software prototype for deliberate capture, mute, private-audio fail-closed behaviour,
      and encrypted remember/recall/delete.
- [x] Build phone-app PWA prototype for deliberate ask, mute, private-audio fail-closed behaviour,
      and encrypted remember/recall/delete. Theme A — Swiss instrument applied to every screen/state.
- [ ] Confirm delivered hardware total and delivery destination, then approve payment.

## Phase 1 — Bench proof

- [ ] Assemble camera, microphone, speaker, button, mute, battery, and charging.
- [x] Firmware skeleton: state machine, pin config, module boundaries, host tests (ESP-IDF build/flash pending hardware).
- [x] Protocol codec: framing, validation, replay window, chunk reassembly.
- [x] Pairing/session crypto host implementation: Ed25519 identity/auth, pairing code, X25519/HKDF AES-256-GCM sessions; protocol v2 wired into firmware and iOS authenticator structure (radio→codec→JSON validation→mutual auth→sealed session; bench/device proof pending).
- [x] Sealed media transfer, provisioning, and digit prompt (firmware + host tests; bench/device proof pending).
- [x] Opus audio path structure (compile-guarded libopus adapter, disabled by default) and native pairing structure; bench/device proof pending hardware.
- [ ] Return a private spoken answer through the glasses speaker.
- [ ] Prove disconnect cannot leak audio to the phone speaker.
- [ ] Prove “remember this” survives restart and can be recalled and deleted.

## Phase 2 — Phone companion and broker

- [x] Pairing/device-status/privacy/diagnostics UI state in PWA (glasses link simulated; native pairing pending).
- [x] Encrypted memory storage with recall, search, edit, export, import, and delete in PWA (production key storage pending native app).
- [x] Hardened authenticated broker: multi-token auth, consent, durable quota/spend accounting, claim check, deployment artifacts.
- [ ] Deploy broker over HTTPS with durable quota/spend accounting and OpenRouter key.
- [x] Sign/page reading verified once against real OpenRouter; uncertainty handling in prompt and flows.
- [x] Bus refusal logic, provider-agnostic transit adapter with synthetic fixtures, and claim check against owner-supplied cited sources; live transit data source still pending.
- [x] iOS-first native companion structure: core state machine, audio fail-closed policy, BLE boundary, Keychain store, session authenticator.
- [x] iOS package tests and unsigned Simulator app compile in GitHub CI.
- [x] Native iOS screens captured in Simulator CI (all tabs + largest accessibility Dynamic Type, pixel-gated); VoiceOver labels audited in code.
- [ ] iOS companion device-verified, with native pairing and Opus audio proven end to end on hardware.
- [x] Broker operations: quota backup/restore tooling, load/chaos tests, observability/runbook docs.

## Phase 3 — Wearable spectacles

- [ ] Move electronics into a wearable frame.
- [ ] Tune camera position, speaker, microphone, controls and mute.
- [ ] Measure battery, heat, mass, fit, radio reliability, and extended wear.
- [ ] Iterate frame and electronics until daily use is comfortable.

## Phase 4 — Custom PCB and release

- [ ] Design split-temple PCB from measured prototype requirements.
- [ ] Validate photo/video quality, latency, battery, heat, and durability.
- [ ] Pass every device acceptance check.
- [ ] Promote the approved `develop` commit to `main`.

## Planning budget ranges

Estimates only; verify live prices before purchase.

- Bench proof: roughly ₹5,000–₹10,000 if basic tools exist; ₹10,000–₹18,000 if tools must be bought.
- Wearable Version 1: roughly ₹20,000–₹45,000.
- Custom PCB Version 2: roughly ₹50,000–₹1,20,000.
- Polished near-normal spectacles: ₹1,50,000–₹4,00,000+ for prototypes, excluding production tooling.
