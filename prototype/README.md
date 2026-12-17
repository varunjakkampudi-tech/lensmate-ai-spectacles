# Software prototype before hardware

This prototype proves the LensMate interaction and privacy rules in software before money is spent on
electronics.

Run it with:

```bash
npm test
```

## Proven by the automated tests

- A deliberate ask turns the capture light on before photo capture.
- Physical microphone mute refuses the question before capture starts.
- The answer plays through the private audio route when it is connected.
- Missing private audio returns text only; the phone speaker is never used.
- Disconnect during playback stops speech and returns text; there is no phone-speaker fallback.
- “Remember this” stores AES-256-GCM ciphertext, supports recall, and deletion removes the record.

## Not proven here

- Real camera focus, sign-reading distance, photo/video quality, or low-light behaviour.
- Real microphone intelligibility, speaker leakage, Bluetooth/Wi-Fi reliability, or latency.
- Battery life, charging time, heat, frame fit, mass, or extended-wear comfort.
- Physical capture-light visibility or a hardware mute switch cutting microphone power.

Those require the bench hardware in [`../hardware/bom.md`](../hardware/bom.md) and the physical checks in
[`../docs/acceptance.md`](../docs/acceptance.md). Passing this software prototype is the gate to approve
the hardware purchase, not a substitute for the bench prototype.
