# Digit asset pipeline

Status: production digit speech assets embedded
(firmware/main/digit_assets/digit-0.pcm..digit-9.pcm, offline TTS,
silence-trimmed, loudness-normalised, manifest + SHA-256 verified by
scripts/build-digit-assets-manifest.mjs --check and digit-assets tests).
Synthetic test tones remain test-only.
`scripts/generate-digit-test-assets.mjs` generates deterministic
sine tones so the digit-asset structure in firmware
(`lm_digit_assets.h`: manifest validation, SHA-256 checking,
private-route playback gating) can be tested end to end.
Production digit speech assets are embedded (see below); pairing
fails closed if any asset is missing or its digest does not match.
Intelligibility and volume on the real glasses speaker remain a
hardware bench check; see `docs/pairing-ux.md`.

## Synthetic test assets

```sh
npm run generate:digit-test-assets            # default output below
node scripts/generate-digit-test-assets.mjs --out <dir>
```

Output (default `tests/fixtures/digit-test-assets/`, gitignored):

- `digit-0.pcm` .. `digit-9.pcm` — one distinct deterministic
  tone per digit (400 Hz + 60 Hz per digit, 300 ms, 10 ms
  fade in/out, amplitude 8000). Frequencies are arbitrary test
  values, not a speech or DTMF claim.
- `manifest.json` — version-1 manifest with a SHA-256 per digit.
- `README.txt` — the synthetic/not-production label.

Every output is labelled **SYNTHETIC TEST TONES — NOT PRODUCTION
SPEECH**. They must never be bundled into a production build and
never played to an owner as a pairing code: hearing a tone
sequence is not the spoken-digit comparison the pairing flow
depends on. Guards:

- The default output directory and `*.pcm` are gitignored, and a
  test asserts no synthetic asset is tracked and the firmware
  build never references them.
- The generator refuses to write into production source trees
  (`firmware/`, `mobile/`, `broker/`, `protocol/`, `prototype/`,
  `media/`).
- The manifest carries `synthetic: true` and `production: false`.

## Format compatibility

The generated assets use exactly the format `lm_digit_assets`
validation accepts, so a future loader test can feed them
through the real validator:

| Manifest field        | `lm_digit_assets` equivalent                              |
| --------------------- | --------------------------------------------------------- |
| `version: 1`          | `LM_DIGIT_ASSETS_MANIFEST_VERSION`                        |
| `count: 10`           | `LM_DIGIT_ASSETS_DIGIT_COUNT`                             |
| `entries[].digit`     | `lm_digit_asset_t.digit` (0-9, each exactly once)         |
| `entries[].format`    | `LM_DIGIT_ASSET_FORMAT_PCM_S16LE_16K_MONO` (`pcm_s16le_16k_mono`) |
| `entries[].bytes`     | `lm_digit_asset_t.len`                                    |
| `entries[].sha256`    | `lm_digit_asset_t.sha256` (hex of the 32-byte digest)     |
| `entries[].durationMs`| within `LM_DIGIT_ASSETS_MIN_MS`..`MAX_MS` (150..1200 ms)  |

Audio is raw s16le PCM, 16 kHz, mono — the internal pipeline
format, so playback needs no resampling or decoding on the
glasses. `scripts/generate-digit-test-assets.test.mjs` verifies
the manifest shape, every digest, durations, determinism (same
bytes every run), the production-tree refusal, and the
production-bundle exclusion.

## Production assets

Digit speech (zero-nine) was produced offline, trimmed, normalised
to -16 LUFS, embedded via EMBED_FILES, and listed in
firmware/main/digit_assets/manifest.json with a SHA-256 per digit;
firmware validates every digest before arming the player, so
corrupt/swapped assets fail closed. Durations 364-658ms, peak/RMS
checked in tests. Remaining bench gate: intelligibility and volume
on the real glasses speaker. The order digits are played in is
code-equivalent and must never be logged.
