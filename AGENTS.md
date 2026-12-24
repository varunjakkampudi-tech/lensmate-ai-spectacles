# Repository rules

- Work directly on `develop` only. Do not create feature or other working branches.
- Promote to `main` only when a release is ready and approved.
- Keep Version 1 limited to the simple tasks in `docs/product.md`.
- Do not add display, messages, social posting, music controls, shopping, ambient listening, person
  recognition, or autonomous actions without explicit owner approval. Deliberate voice calls with the AI
  were approved 2026-12-24 (docs/voice-call.md): explicit start/stop, per-call consent, private audio
  only, physical mute ends the call, no always-on listening, no recording by default.
- Deliberate capture only. No always-on recording or background camera use.
- No capture light. Physical microphone mute is a product requirement, not an optional feature.
- Never fall back from private glasses audio to the phone speaker.
- Do not commit secrets, credentials, recordings, photos, videos, or personal data.
- Do not claim hardware, battery, quality, latency, or comfort results without physical measurements.
- Do not put a person's name in app or website UI, placeholders, examples, or credits. Use generic text.
