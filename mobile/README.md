# Mobile companion

A runnable phone-first PWA prototype lives in [`prototype-pwa/`](prototype-pwa/). It tests the
deliberate ask flow, simulated mic mute, private-audio fail-closed behaviour, and encrypted
remember/recall/delete before hardware is bought. The production native companion will also live
here after the platform/framework decision.

Responsibilities:

- Pair and authenticate the glasses.
- Receive voice questions, photos, and short videos.
- Coordinate AI requests through the broker.
- Store saved media and notes encrypted.
- Recall, search, edit, export, and delete memories.
- Privacy controls, device status, battery state, and diagnostics.
- Stop speech or switch to text if the private audio route disconnects.

Production framework and platform priority are open decisions. The PWA is a prototype only; it does
not prove native background Bluetooth, verified private-audio routing, or production key storage.
Do not build a large feature surface beyond the simple tasks in `../docs/product.md`.
