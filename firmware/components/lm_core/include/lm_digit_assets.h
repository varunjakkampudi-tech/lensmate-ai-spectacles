#ifndef LM_DIGIT_ASSETS_H
#define LM_DIGIT_ASSETS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "audio_frame.h"
#include "lm_audio_task.h"
#include "lm_digit_prompt.h"
#include "lm_err.h"

/*
 * Recorded digit-asset pipeline structure for the pairing prompt
 * (docs/pairing-ux.md, lm_digit_prompt.h).
 *
 * lm_digit_prompt renders the confirmation code as tokens and gates
 * delivery to the private glasses route, but no recorded digit audio
 * exists yet: app_main's sink refuses, so pairing fails closed. This
 * module is the structure those assets will land in -- a manifest
 * format, its validation, and a token sink adapter that turns digit
 * tokens into private-route PCM frames. It contains NO audio assets
 * (none are generated or bundled here), no TTS, and no logging: the
 * order digits are played in is code-equivalent and must never be
 * logged, here or by callers.
 *
 * Asset format (the only format validation accepts): raw s16le PCM,
 * 16 kHz, mono -- the internal pipeline format (audio_frame.h), so
 * playback needs no resampling or decoding on the glasses. Assets
 * are recorded/produced offline, embedded by the build, and listed
 * in a manifest with a SHA-256 per digit; validation verifies every
 * digest through an injected hash op before any playback, so a
 * corrupt or swapped asset set fails closed instead of speaking the
 * wrong digits (which would void the owner comparison).
 *
 * Playback gate: the adapter re-samples the route through a callback
 * before every token and refuses anything but
 * LM_AUDIO_ROUTE_GLASSES_PRIVATE -- there is no phone-speaker value
 * to fall back to, and a route change mid-code stops delivery (the
 * digit-prompt layer then aborts the attempt). Frames go to an
 * injected frame sink; on device that is lm_audio_task LOCAL_PROMPT
 * playback under the pairing grant. Pause tokens go to an injected
 * pause op (timing only, no audio).
 *
 * TODO(bench/owner): record the assets, measure prompt volume cap
 * and speaker leakage, tune digit duration bounds and pacing
 * (docs/pairing-ux.md D3). Duration bounds below are proposals that
 * reject obviously wrong assets, not intelligibility claims.
 */

#define LM_DIGIT_ASSETS_MANIFEST_VERSION 1u
#define LM_DIGIT_ASSETS_DIGIT_COUNT 10u
/* Per-digit duration bounds at 16 kHz. A spoken digit is well under
 * a second; anything outside this is the wrong asset, not a tuning
 * difference. TODO(bench): confirm against recorded assets. */
#define LM_DIGIT_ASSETS_MIN_MS 150u
#define LM_DIGIT_ASSETS_MAX_MS 1200u
#define LM_DIGIT_ASSETS_MIN_BYTES \
    (LM_AUDIO_SAMPLE_RATE_HZ * LM_DIGIT_ASSETS_MIN_MS / 1000u * 2u)
#define LM_DIGIT_ASSETS_MAX_BYTES \
    (LM_AUDIO_SAMPLE_RATE_HZ * LM_DIGIT_ASSETS_MAX_MS / 1000u * 2u)

typedef enum {
    LM_DIGIT_ASSET_FORMAT_NONE = 0,
    LM_DIGIT_ASSET_FORMAT_PCM_S16LE_16K_MONO /* only accepted format */
} lm_digit_asset_format_t;

typedef struct {
    uint8_t digit; /* 0..9, each exactly once per manifest */
    lm_digit_asset_format_t format;
    const uint8_t *data; /* s16le PCM bytes, build-embedded */
    size_t len;          /* bytes; even, within duration bounds */
    uint8_t sha256[32];  /* digest of data; all-zero is invalid */
} lm_digit_asset_t;

typedef struct {
    uint32_t version; /* LM_DIGIT_ASSETS_MANIFEST_VERSION */
    size_t count;     /* must be LM_DIGIT_ASSETS_DIGIT_COUNT */
    const lm_digit_asset_t *entries;
} lm_digit_assets_manifest_t;

/* Injected SHA-256 (platform primitive, same shape as lm_media_ops_t).
 * Required: validation without digest verification fails closed. */
typedef lm_err_t (*lm_digit_assets_sha256_fn)(void *ctx,
                                              const uint8_t *data,
                                              size_t len,
                                              uint8_t out[32]);

/*
 * Validate a manifest completely: version, exact digit set 0..9 with
 * no duplicates or gaps, format, length bounds, non-null data, and
 * every SHA-256 digest (constant-time compare). Any failure is
 * LM_ERR_CORRUPT (or LM_ERR_INVALID for null arguments) and no asset
 * from the manifest may be played. Pure apart from the hash op.
 */
lm_err_t lm_digit_assets_validate_manifest(
    const lm_digit_assets_manifest_t *manifest,
    lm_digit_assets_sha256_fn sha256, void *sha256_ctx);

/* Look up one digit in a validated manifest. NULL when absent or the
 * digit is out of range. Does not re-verify digests; validate first. */
const lm_digit_asset_t *lm_digit_assets_find(
    const lm_digit_assets_manifest_t *manifest, uint8_t digit);

/* Total asset bytes / spoken duration helpers for build budgeting.
 * Return 0 for a null/invalid-shape manifest. */
size_t lm_digit_assets_total_bytes(
    const lm_digit_assets_manifest_t *manifest);
uint32_t lm_digit_assets_digit_duration_ms(const lm_digit_asset_t *asset);

/*
 * Playback adapter: an lm_digit_prompt_sink_fn-compatible sink.
 *
 * route_fn is sampled before every token; anything but the private
 * glasses route refuses with the frame/pause sinks untouched.
 * enqueue_frame receives whole 20 ms frames (final frame of a digit
 * zero-padded) for lm_audio_task LOCAL_PROMPT playback; pause
 * receives group/end pacing in milliseconds. Both sinks are required.
 */
typedef struct {
    const lm_digit_assets_manifest_t *manifest; /* validated at init */
    lm_audio_route_t (*route_fn)(void *ctx);
    lm_err_t (*enqueue_frame)(void *ctx,
                              const int16_t frame[LM_AUDIO_FRAME_SAMPLES]);
    lm_err_t (*pause)(void *ctx, uint16_t pause_ms);
    void *ctx;
    bool ready; /* manifest validated; false refuses every token */
    /* Frame scratch, zeroized after every digit and on every error.
     * The assets themselves are public recordings, not secrets; the
     * sequence they are played in is what must not leak or log. */
    int16_t scratch[LM_AUDIO_FRAME_SAMPLES];
} lm_digit_assets_player_t;

/*
 * Validate the manifest (digests included) and arm the player.
 * Missing ops, an invalid manifest, or a null hash op leave the
 * player not-ready and return the error: pairing then fails closed
 * at the digit-prompt layer, exactly as it does today.
 */
lm_err_t lm_digit_assets_player_init(
    lm_digit_assets_player_t *player,
    const lm_digit_assets_manifest_t *manifest,
    lm_digit_assets_sha256_fn sha256, void *sha256_ctx,
    lm_audio_route_t (*route_fn)(void *ctx),
    lm_err_t (*enqueue_frame)(void *ctx,
                              const int16_t frame[LM_AUDIO_FRAME_SAMPLES]),
    lm_err_t (*pause)(void *ctx, uint16_t pause_ms), void *ctx);

/*
 * Sink compatible with lm_digit_prompt_sink_fn: pass the player as
 * ctx. DIGIT tokens enqueue that digit's frames then honour
 * pause_after_ms; GROUP_PAUSE/END honour their pause only. Refuses
 * (sinks untouched) when not ready or the sampled route is not the
 * private glasses route. Never logs the digit.
 */
lm_err_t lm_digit_assets_player_sink(void *ctx,
                                     const lm_digit_prompt_token_t *token);

/* Disarm and zeroize scratch. Safe in any state. */
void lm_digit_assets_player_reset(lm_digit_assets_player_t *player);

#endif /* LM_DIGIT_ASSETS_H */
