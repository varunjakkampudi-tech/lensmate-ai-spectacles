# Mobile companion

A runnable phone-first PWA prototype lives in [`prototype-pwa/`](prototype-pwa/). It models the
full companion flow — pairing state machine, deliberate ask, bus/claim flows, encrypted
remember/recall/search/edit/export/import/delete, broker settings/health, diagnostics, and
offline install — before hardware is bought. The production native companion will also live here
after the platform/framework decision.

**Honest boundary:** the glasses link, physical mic mute, battery, firmware, and private-audio
playback in the PWA are **simulated and labelled simulated in the UI and docs**. Real in the PWA:
AES-GCM encrypted memories (ciphertext-only at rest), the 1280px cloud-photo resize, per-send
consent, and broker HTTP requests with typed errors. See
[`prototype-pwa/README.md`](prototype-pwa/README.md) for the full real-vs-simulated list,
prototype-only security limits (browser-local memory key, session-only device token), and the
production native requirements checklist.

Responsibilities (production native companion):

- Pair and authenticate the glasses over BLE; reject unpaired/replayed senders.
- Receive voice questions, photos, and short videos with integrity checks and retry/resume.
- Coordinate AI requests through the broker; provider credentials never reach the app.
- Store saved media and notes encrypted with Keychain/Keystore-backed keys.
- Recall, search, edit, export, and delete memories.
- Privacy controls, device status, battery state, and diagnostics.
- Stop speech or switch to text if the private audio route disconnects; never fall back to the
  phone speaker.

Production framework and platform priority are open decisions. The PWA does not prove native
background Bluetooth, verified private-audio routing, or production key storage. Do not build a
large feature surface beyond the simple tasks in `../docs/product.md`.
