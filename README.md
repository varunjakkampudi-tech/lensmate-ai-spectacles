# LensMate AI Spectacles

Wear the glasses, ask about what you are looking at, and hear the answer privately in your ear. If something
matters, say “remember this” and ask for the photo or note later.

The glasses handle the camera, microphone, speaker, and controls. The phone handles AI requests and encrypted
storage.

## Simple tasks

LensMate Version 1 does only these things:

1. Ask about what you see and hear a private spoken answer.
2. Read a sign or explain a page.
3. Take high-quality photos and short videos on command.
4. Say “remember this” to save a photo or note, then recall it later.
5. Ask whether an approaching bus is yours when route and location data are reliable.
6. With consent, check something you heard against reliable cited sources.

LensMate does not claim to detect lying. It does not record always-on. The owner controls what it captures,
saves, or sends to the cloud.

## Privacy controls

- Deliberate capture only.
- No capture light.
- Physical microphone mute.
- Private glasses audio only; disconnect stops speech or switches to text, never the phone speaker.
- Encrypted phone storage for saved photos, videos, and notes.
- No face recognition or person identification.

## Repository map

| Path        | Purpose                                                     |
| ----------- | ----------------------------------------------------------- |
| `firmware/` | Glasses firmware for camera, mic, speaker, controls, radio  |
| `mobile/`   | Phone companion for pairing, AI, encrypted memory, settings |
| `broker/`   | Minimal authenticated AI relay and spend/privacy controls   |
| `protocol/` | Versioned glasses-to-phone messages                         |
| `hardware/` | Bill of materials, wiring, frame, and test evidence         |
| `prototype/`| Software prototype and privacy-state tests before hardware  |
| `docs/`     | Product, architecture, hardware, acceptance, and roadmap    |

## Current status

Software-complete, hardware-pending. Implemented and test-covered: the versioned glasses-to-phone
protocol codec (framing, replay window, chunk reassembly), the hardened AI broker (auth, consent,
durable quota/spend accounting, claim checking against owner-supplied sources, deployment
artifacts), the phone companion PWA (encrypted memories with search/edit/export, device state,
diagnostics, broker integration), and the ESP32-S3 firmware skeleton with host-tested state
machine. A real OpenRouter sign-reading answer is verified with `openai/gpt-4o-mini` under
zero-data-retention privacy settings.

Not done, and not claimed: physical glasses, ESP-IDF compilation or flashing, wireless pairing/
transport, native mobile app with secure key storage and verified private-audio routing, broker
deployment, and every physical acceptance check. The PWA glasses link, mute, and private audio are
simulated and labelled as such. Hardware purchase is deferred until the delivered total is
confirmed and approved.

Run everything with `npm run check` (software) and `npm run test:firmware` (firmware host tests).
Start with [`docs/product.md`](docs/product.md), then
[`docs/security.md`](docs/security.md), [`docs/testing.md`](docs/testing.md), and
[`docs/roadmap.md`](docs/roadmap.md).

## Branch rule

Work directly on `develop` only. Do not create feature or other working branches. Promote to `main` only when
a release is ready.
