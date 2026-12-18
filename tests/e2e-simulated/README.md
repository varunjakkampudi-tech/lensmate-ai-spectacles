# Simulated end-to-end ask flow

One harness that runs the whole ask chain in simulation, using only the
existing modules — no duplicated logic:

```text
simulated glasses driver          phone PWA logic              broker (mock)
protocol/src session + wire  <->  mobile/prototype-pwa    <->  broker/src/app.mjs
sealed frames, chunked media      state / device / broker       providerMode "mock",
                                  client / flows / memory       ephemeral localhost
```

Run it with:

```sh
node --test tests/e2e-simulated/*.test.mjs
```

It is also part of `npm test`.

## What it proves (in simulation)

- **Deliberate ask only.** No capture or media frames exist before the ask
  press; a heartbeat alone captures nothing. The photo then travels as
  sealed, chunked protocol media and is reassembled (out of order) with its
  SHA-256 verified before release.
- **Mute refusal.** With the simulated physical mute switch muted, the ask
  press is refused on the glasses (cancel frame, no capture, no media), the
  PWA refuses independently, and the broker is never contacted.
- **Per-send consent.** The PWA broker client refuses to send without
  explicit consent for that ask; with consent it sends exactly one request
  (JPEG cloud copy + question) to the broker mock, whose logs contain no
  question, answer, or token.
- **Private audio, fail closed.** A successful answer plays on simulated
  private audio. Losing the private route during playback stops speech and
  keeps the answer as text; losing it before the answer arrives means speech
  never starts. Resume without the private route is refused. The phone
  speaker is never used.
- **Remember / recall.** A deliberate remember press leads to an encrypted
  memory record (ciphertext-only envelope), which decrypts back, is
  searchable, and cannot be read with a different key.
- **No capture light.** No payload in the flow carries a light/LED field,
  the protocol codec rejects such a field as unknown, and the protocol
  schema/constants define none.

## What it does not prove

Simulation proves logic, never hardware. This harness does not run the C
firmware (the JavaScript protocol modules are the portable mirror the
firmware is ported from), and it says nothing about camera, microphone,
speaker, radio/BLE, battery, fit, OS audio routing, speech recognition (the
question is the PWA sign preset), canvas image resizing (only the 1280px
size plan is checked), or real provider answers (broker mock mode). Keys are
generated in memory per run and the broker token is an obvious fake; no real
secrets or personal data are used.
