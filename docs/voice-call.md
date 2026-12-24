# Voice call (talk with the AI)

Owner requirement (2026-12-24): from LensMate, talk with the AI like a mobile
voice-agent call — natural back-and-forth, including interrupting mid-answer.

## Experience

- Deliberate start only: a long press on the glasses (or Start in the app)
  begins a call. No wake word, no ambient listening.
- Talk naturally. Server voice-activity detection handles turns; speaking
  while the AI talks interrupts it, like a phone call. A short press (or
  Interrupt in the app) also stops the current answer.
- Optional sight: one deliberate photo can be shared into the conversation
  ("look at this") — a single resized JPEG on an explicit tap/press, never
  a video stream and never automatic.
- Deliberate end: long press again, End in the app, the physical mute
  switch, glasses disconnect, private-audio loss, or the session cap each
  end the call immediately. Audio never falls back to the phone speaker.
- Nothing is recorded or saved by default. Transcription is off; saving a
  note remains a separate explicit "remember this" action.

## Architecture

```text
Glasses mic/speaker <-> phone (WebRTC) <-> AI provider (speech-to-speech)
                              ^
                              | short-lived ephemeral secret only
                        LensMate broker (auth, consent, quota, minting)
```

- The broker never relays audio. It authenticates the device token, checks
  per-call consent plus private-audio and unmuted attestations, reserves
  quota for the capped session, and mints an ephemeral client secret
  (`POST /v1/voice/session`). The provider key stays on the broker.
- The phone connects directly to the provider over WebRTC (echo
  cancellation and noise suppression on capture; jitter buffering and
  interruption handling by the realtime session).
- On real glasses, mic audio reaches the phone over the existing encrypted
  glasses link and answer audio returns only on the verified private
  route. The physical mute switch cuts mic power and ends the call in
  firmware state as well as in the app.
- Session cap: 5 minutes by default (`VOICE_MAX_SESSION_SECONDS`, 30–1800).
  The app enforces the cap locally; the ephemeral secret expires after
  60 seconds for starting a session.

## Provider choice (researched 2026-12-24)

| Option | Transport | Client secret | Notes |
| --- | --- | --- | --- |
| OpenAI Realtime (`gpt-realtime-2.1-mini`) | WebRTC from browser/mobile | Yes, ephemeral | Speech-to-speech, server VAD, interruption, image input. Audio token pricing; mini is the low-cost tier. Chosen. |
| OpenAI Realtime (`gpt-realtime-2.1`) | WebRTC | Yes | Higher quality, roughly 3x the mini audio price. Allowlist-gated upgrade. |
| OpenRouter Realtime (alpha) | Server-side WebSocket only | No | No browser client secrets in alpha, so the broker would have to relay raw audio; session/balance limits and alpha terms can change. Not wired up. Revisit if client secrets and zero-data-retention terms are confirmed. |
| ChatGPT app voice | Consumer app | n/a | A ChatGPT subscription is not API access; it cannot be embedded in LensMate. |

Cost guardrails: mini model by default, 5-minute cap, conservative
per-session estimate reserved against the existing monthly spend cap
before minting (`VOICE_ESTIMATED_COST_USD`, default 0.25), short-answer
instructions, no tools. The broker cannot observe actual call usage, so
the estimate settles the reservation; reconcile against provider billing
before raising caps. Indicative provider pricing checked 2026-12-24:
mini audio about $10/$20 per 1M input/output audio tokens — verify on the
provider pricing page before enabling, prices change.

Privacy notes: voice streams to the provider only during a consented call.
Provider data-retention terms for realtime audio must be confirmed on the
actual account before enabling in production; do not assume the existing
zero-data-retention routing for text/vision asks covers realtime voice.

## Configuration (broker)

```text
VOICE_PROVIDER_MODE=disabled|mock|openai-realtime   (default disabled)
VOICE_PROVIDER_API_KEY=...                          (broker only, never in app/glasses)
VOICE_MODEL=gpt-realtime-2.1-mini
VOICE_ALLOWED_MODELS=gpt-realtime-2.1-mini
VOICE_NAME=marin
VOICE_MAX_SESSION_SECONDS=300
VOICE_ESTIMATED_COST_USD=0.25
```

Mock mode exercises consent, quota, UI, interruption, photo-share, and
fail-closed endings with no microphone, no network, and no spending. Mock
is refused in production.

## Status and remaining gates

Implemented pre-hardware: broker minting route with auth/consent/quota,
PWA Talk UI and WebRTC client, interruption, deliberate photo context,
fail-closed endings, tests, and this design.

Not yet proven: a real provider account/key and billing approval, live
call quality/latency/cost measurement, glasses mic/speaker echo behaviour
at close range, BLE audio throughput for full-duplex voice, and
real-device private-route verification. Those need the Phase 2/3 hardware
and an explicit spending decision; until then voice stays disabled by
default outside mock testing.
