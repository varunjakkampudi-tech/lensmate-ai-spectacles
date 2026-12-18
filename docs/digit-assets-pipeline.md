# Digit asset pipeline

Status: synthetic test assets only. No recorded digit speech
exists yet, and nothing in this pipeline produces it.
`scripts/generate-digit-test-assets.mjs` generates deterministic
sine tones so the digit-asset structure in firmware
(`lm_digit_assets.h`: manifest validation, SHA-256 checking,
private-route playback gating) can be tested end to end before
recorded assets land. Pairing still fails closed until real
assets are recorded, reviewed, and embedded; see
`docs/pairing-ux.md`.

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

## Production assets (future, not this pipeline)

Real digit assets are recorded or produced offline, reviewed for
intelligibility and volume on hardware, embedded by the build,
and listed in a manifest the firmware validates (digests
included) before any playback. The order digits are played in is
code-equivalent and must never be logged. Until that work is
done and measured, the pairing prompt refuses and pairing fails
closed — synthetic tones do not change that.
