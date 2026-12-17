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

Clean restart. The software prototype and phone-app PWA prototype prove deliberate capture, mute
refusal, private-audio fail-closed behaviour, and encrypted remember/recall/delete in simulation.
No physical glasses, firmware, production mobile app, or wireless link exists yet. The authenticated AI broker exists in mock/OpenRouter-ready form. Hardware
purchase is deferred until the delivered total is confirmed and approved.

Start with [`docs/product.md`](docs/product.md), then
[`docs/prototype-before-hardware.md`](docs/prototype-before-hardware.md) and
[`docs/roadmap.md`](docs/roadmap.md).

## Branch rule

Work directly on `develop` only. Do not create feature or other working branches. Promote to `main` only when
a release is ready.
