# LensMate phone-app prototype

This is a runnable phone-first PWA prototype for testing the LensMate companion flow before buying
glasses hardware.

## Run locally

From the repository root:

```bash
python3 -m http.server 4173 --directory mobile/prototype-pwa
```

Open `http://localhost:4173` on a computer, or serve it over HTTPS / a trusted local network address
to test on a phone. Camera capture and service-worker install behaviour depend on browser support
and secure-context rules.

## What it proves

- Deliberate photo selection/capture flow with no capture light.
- Question entry with quick prompts for sign reading, page explanation, and bus checking.
- Simulated physical microphone mute refusing a question before capture.
- Simulated private-audio disconnect failing closed to text, never the phone speaker.
- “Remember this” saving photo/note data as AES-GCM ciphertext in browser storage, then recalling
  and deleting it.
- Bus-check refusal when reliable route/location data is unavailable.
- Cloud photo preparation: the broker receives a JPEG copy capped at a 1280px long edge
  (quality 0.82) to control paid vision-model cost; re-encoding also strips camera metadata.
  The original photo is kept untouched for preview and encrypted memories.

## What it does not prove

- Real glasses camera, microphone, speaker, radio, battery, heat, or frame comfort.
- Real AI vision answers unless the broker is running with a configured OpenRouter key and the user enables “Send photo to AI broker” in the prototype.
- Verified private audio routing on a phone.
- Production key storage. The prototype key is stored in browser local storage only to test the
  encrypted-memory flow across reloads. Production must use platform secure storage / Keychain /
  Keystore-backed keys.
- Native iOS/Android background Bluetooth behaviour. That requires the native companion decision.
