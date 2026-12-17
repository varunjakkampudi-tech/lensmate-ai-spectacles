# Security and privacy model

This document is the threat model for LensMate Version 1. It states what is protected, from whom, by
which mechanism, and what remains unproven. A control listed as "required" is a release blocker, not
an aspiration. A control listed as "implemented" must point at code and tests; anything else is a plan.

## Assets

- Captured photos, videos, and voice questions before the owner decides to save or send them.
- Saved memories (media, notes, answers) on the phone.
- The AI provider API key and the broker device tokens.
- The owner's location and routine, which photos, bus questions, and timestamps can reveal.
- Availability of the owner's AI budget (the provider key has a hard monthly cap).

## Trust boundaries

```text
Glasses  --(1) wireless link-->  Phone  --(2) HTTPS-->  Broker  --(3) HTTPS-->  AI provider
```

1. **Glasses to phone.** Untrusted radio environment. Anyone in range can transmit, replay, jam, or
   attempt to pair. The link must authenticate both ends, encrypt payloads, reject replays, and bound
   every message size. Protocol version 2 provides this at the protocol layer, host-implemented and
   tested: version 1 framing only for bootstrap (hello/pairing), mutual signed-ephemeral auth
   (Ed25519 identity signatures binding both X25519 ephemeral keys), and all session traffic inside
   AES-256-GCM `sealed_frame`s with header-bound AAD and replay windows. There is no version 1
   plaintext session fallback; a peer without version 2 is refused. The codec enforces framing,
   bounds, and integrity (CRC per frame, SHA-256 per media object). Still missing before the link
   carries real media: BLE/Wi-Fi transport binding, on-device key storage,
   auth rate limiting/expiry timing, and physical proof. On-device Ed25519 binds to the
   pinned `espressif/libsodium` component (mbedTLS has none; `ed25519-decision.md`) and
   fails closed with `LM_ERR_NOT_SUPPORTED` if that component is absent from the build;
   it is wired but not yet ESP-IDF-compile- or hardware-proven.
2. **Phone to broker.** Internet-facing. The broker authenticates a per-device token, requires
   explicit per-request cloud consent, bounds body/question/image size, and enforces quota and spend
   caps. TLS terminates at the reverse proxy; the broker itself binds to localhost only.
3. **Broker to provider.** The provider sees the image and question the owner consented to send.
   Provider privacy settings (zero data retention, no training on inputs) are part of the security
   posture and must not be weakened to reach free models. The broker sends the minimum: one resized
   image copy with camera metadata stripped, the question, and a system prompt. No location, device
   identifiers, or memory content are attached.

## Threats and controls

| Threat | Control | Status |
| --- | --- | --- |
| Someone nearby records through the glasses without the owner acting | Deliberate physical control required for every capture; no always-on or background capture; no wake word in Version 1 | Required in firmware state machine; physical proof pending hardware |
| Microphone live while owner believes it is muted | Physical switch cuts microphone power; firmware also reads mute sense and refuses/aborts recording; onboard always-powered microphone is never initialised and must be removed or disabled in the wearable revision | Required; bench continuity test pending hardware |
| Bystanders get no recording indication | Accepted product decision: there is **no capture light**. Mitigation is deliberate capture, short clips, owner responsibility, and never recording conversations ambiently. This trade-off is recorded here so it is never rediscovered as a bug | Decided by owner |
| Answer audio leaks to people nearby | Playback only through glasses/private route; disconnect or missing route fails closed to text; phone-speaker fallback is forbidden in code and tests | Implemented in prototype logic; real route proof pending hardware/native app |
| Stolen or lost phone exposes memories | Saved media/notes encrypted at rest (AES-GCM); production keys in platform secure storage (Keychain/Keystore), never in app storage; export is explicit and warned | Prototype encryption implemented; production key storage requires native app |
| Stolen glasses expose media | Glasses hold no saved media library and no provider credentials; unsaved captures are transient and discarded on cancel/disconnect/timeout; no unencrypted microSD in Version 1 | Required in firmware; pending hardware |
| Fake glasses or replayed frames inject media/commands | Pairing with owner confirmation, mutual signed-ephemeral auth (ephemeral substitution fails signature verification), AES-256-GCM sealed session frames with header-bound AAD, monotonic sequence replay window, per-object SHA-256, strict message validation and bounds, no plaintext-session downgrade | Protocol v2 host-implemented/tested end to end over wire frames; transport binding, firmware, key storage, and device proof pending |
| Fake phone or network attacker calls the broker | Per-device bearer tokens (long, random, revocable, compared as digests in constant time), HTTPS only, strict CORS, rate limits, spend cap | Implemented in broker; deployment pending |
| Runaway cost from a bug or abuse | Provider key monthly cap, broker per-token daily/minute quota, durable spend accounting with reserve/settle, resized cloud image copies | Implemented in broker/PWA; provider cap set by owner |
| Provider or broker logs retain private content | Broker stores no image/question/answer; structured logs carry only request id, route, status, duration, model, token id, and cost; provider zero-data-retention setting kept on | Implemented in broker; log review is a release check |
| Model identifies people or claims lie detection | System prompt forbids both; product rules forbid person-recognition features; claim checks require consent and cited sources and state uncertainty | Implemented in prompt/product rules; model behaviour sampled in tests, not guaranteed |
| Bus answer sends owner to the wrong bus | Confirm only when visible route, location, and current route data agree; refuse on stale/missing/conflicting data | Logic implemented; live transit data source not yet integrated |
| Secrets committed to the public repo | `.gitignore` for env/key material, repo check script scans for key-shaped strings, review rule: no secrets, captures, recordings, or personal data in source control | Implemented; scan is a safety net, not proof |
| Supply-chain compromise of dependencies | Broker, protocol, PWA, and prototype use zero runtime npm dependencies; firmware uses ESP-IDF/registry components only, crypto pinned exactly (`espressif/libsodium ==1.0.21`, `ed25519-decision.md`); CI runs the same checks as local | Implemented by construction; commit `dependencies.lock` after first IDF build and re-audit on every pin bump |

## Data handling rules

- Capture is deliberate. Nothing is recorded before the owner's control action, and the microphone
  records only the deliberate question.
- Unsaved media and request audio are not retained by default on glasses, phone, or broker.
- Cloud sending needs explicit consent per request in the prototype; any future "always allow"
  setting needs its own owner decision and a visible indicator in the app.
- The cloud image copy is resized and re-encoded, which strips camera metadata including location.
  The original stays on the phone for encrypted memories.
- Saved memories are encrypted, searchable, editable, exportable, and deletable by the owner.
  Deletion removes the ciphertext record; export produces plaintext only after an explicit action.
- No face recognition, person identification, voice identification, or people search, in any phase,
  without a new explicit owner decision that supersedes this document.

## Key and token handling

- Provider API key: server environment/secret store only. Never in glasses, app, repo, logs, or chat.
- Device tokens: generated long and random, one per device, stored on the broker as digests,
  revocable by id, rotated on suspicion of leak. The phone holds its token in platform secure
  storage in production; the PWA prototype keeps it session-only.
- Pairing keys: Ed25519 identity keys generated on-device, private keys never leave the device;
  fingerprints are what the owner compares during pairing. Per-session X25519 ephemeral keys are
  authenticated by identity signatures over both ephemeral public keys, used once, and discarded;
  session keys are HKDF-derived per direction and never transmitted.
- Memory encryption keys: platform secure storage in production. The PWA prototype's browser-local
  key exists only to test the flow and must never hold real memories.

## What is not yet proven

- Wireless transport binding of the host-tested protocol v2 session crypto, on-device
  Ed25519 (libsodium component wired; ESP-IDF compile, flash cost, and hardware vectors
  still unproven — `ed25519-decision.md`), on-device key storage, auth rate
  limiting/expiry timing, replay behaviour on a real radio, and
  jamming behaviour. (The v2 auth transcript does cover both ephemeral keys; that part is
  host-implemented and tested, not yet proven on hardware.)
- Physical mute cutting microphone power, speaker leakage, and private-route behaviour on real calls
  and disconnects.
- Native secure storage, background Bluetooth behaviour, and OS audio-route pinning.
- Broker deployment hardening on the real host (TLS, firewall, backups, log rotation).

Each item maps to a check in [`acceptance.md`](acceptance.md) or the release checklist. Until then,
LensMate is a development system, not a finished private product.

See also: [identity key storage](identity-key-storage.md) and [Ed25519 component decision](ed25519-decision.md).
