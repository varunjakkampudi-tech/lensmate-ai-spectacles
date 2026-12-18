#include "lm_digit_assets.h"

#include <string.h>

/* See lm_digit_assets.h and docs/pairing-ux.md. No assets, no TTS,
 * no logging: manifest validation + private-route token playback. */

static void secure_zero(void *ptr, size_t len)
{
    if (ptr == NULL) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
}

static bool digest_equal(const uint8_t a[32], const uint8_t b[32])
{
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static bool digest_is_zero(const uint8_t digest[32])
{
    uint8_t any = 0;
    for (size_t i = 0; i < 32; i++) {
        any |= digest[i];
    }
    return any == 0;
}

lm_err_t lm_digit_assets_validate_manifest(
    const lm_digit_assets_manifest_t *manifest,
    lm_digit_assets_sha256_fn sha256, void *sha256_ctx)
{
    if (manifest == NULL || sha256 == NULL) {
        return LM_ERR_INVALID; /* no digest check, no playback */
    }
    if (manifest->version != LM_DIGIT_ASSETS_MANIFEST_VERSION ||
        manifest->count != LM_DIGIT_ASSETS_DIGIT_COUNT ||
        manifest->entries == NULL) {
        return LM_ERR_CORRUPT;
    }
    bool seen[LM_DIGIT_ASSETS_DIGIT_COUNT] = {false};
    for (size_t i = 0; i < manifest->count; i++) {
        const lm_digit_asset_t *asset = &manifest->entries[i];
        if (asset->digit >= LM_DIGIT_ASSETS_DIGIT_COUNT ||
            seen[asset->digit]) {
            return LM_ERR_CORRUPT; /* duplicate or out-of-range digit */
        }
        seen[asset->digit] = true;
        if (asset->format != LM_DIGIT_ASSET_FORMAT_PCM_S16LE_16K_MONO ||
            asset->data == NULL || (asset->len % 2u) != 0 ||
            asset->len < LM_DIGIT_ASSETS_MIN_BYTES ||
            asset->len > LM_DIGIT_ASSETS_MAX_BYTES ||
            digest_is_zero(asset->sha256)) {
            return LM_ERR_CORRUPT;
        }
        uint8_t digest[32];
        lm_err_t err = sha256(sha256_ctx, asset->data, asset->len, digest);
        bool match = err == LM_OK && digest_equal(digest, asset->sha256);
        secure_zero(digest, sizeof(digest));
        if (!match) {
            /* Wrong/corrupt asset: speaking it would void the owner
             * code comparison. Fail closed, play nothing. */
            return LM_ERR_CORRUPT;
        }
    }
    for (size_t digit = 0; digit < LM_DIGIT_ASSETS_DIGIT_COUNT; digit++) {
        if (!seen[digit]) {
            return LM_ERR_CORRUPT; /* a missing digit is a broken set */
        }
    }
    return LM_OK;
}

const lm_digit_asset_t *lm_digit_assets_find(
    const lm_digit_assets_manifest_t *manifest, uint8_t digit)
{
    if (manifest == NULL || manifest->entries == NULL ||
        digit >= LM_DIGIT_ASSETS_DIGIT_COUNT) {
        return NULL;
    }
    for (size_t i = 0; i < manifest->count; i++) {
        if (manifest->entries[i].digit == digit) {
            return &manifest->entries[i];
        }
    }
    return NULL;
}

size_t lm_digit_assets_total_bytes(
    const lm_digit_assets_manifest_t *manifest)
{
    if (manifest == NULL || manifest->entries == NULL ||
        manifest->count != LM_DIGIT_ASSETS_DIGIT_COUNT) {
        return 0;
    }
    size_t total = 0;
    for (size_t i = 0; i < manifest->count; i++) {
        total += manifest->entries[i].len;
    }
    return total;
}

uint32_t lm_digit_assets_digit_duration_ms(const lm_digit_asset_t *asset)
{
    if (asset == NULL ||
        asset->format != LM_DIGIT_ASSET_FORMAT_PCM_S16LE_16K_MONO) {
        return 0;
    }
    /* samples = len/2; ms = samples * 1000 / 16000 = len / 32. */
    return (uint32_t)(asset->len / 32u);
}

lm_err_t lm_digit_assets_player_init(
    lm_digit_assets_player_t *player,
    const lm_digit_assets_manifest_t *manifest,
    lm_digit_assets_sha256_fn sha256, void *sha256_ctx,
    lm_audio_route_t (*route_fn)(void *ctx),
    lm_err_t (*enqueue_frame)(void *ctx,
                              const int16_t frame[LM_AUDIO_FRAME_SAMPLES]),
    lm_err_t (*pause)(void *ctx, uint16_t pause_ms), void *ctx)
{
    if (player == NULL) {
        return LM_ERR_INVALID;
    }
    memset(player, 0, sizeof(*player));
    if (route_fn == NULL || enqueue_frame == NULL || pause == NULL) {
        return LM_ERR_INVALID;
    }
    lm_err_t err =
        lm_digit_assets_validate_manifest(manifest, sha256, sha256_ctx);
    if (err != LM_OK) {
        return err; /* not ready: every token will refuse */
    }
    player->manifest = manifest;
    player->route_fn = route_fn;
    player->enqueue_frame = enqueue_frame;
    player->pause = pause;
    player->ctx = ctx;
    player->ready = true;
    return LM_OK;
}

void lm_digit_assets_player_reset(lm_digit_assets_player_t *player)
{
    if (player == NULL) {
        return;
    }
    secure_zero(player->scratch, sizeof(player->scratch));
    memset(player, 0, sizeof(*player));
}

/* Enqueue one digit asset as whole frames, last frame zero-padded.
 * Scratch is zeroized on every exit. */
static lm_err_t play_digit(lm_digit_assets_player_t *player,
                           const lm_digit_asset_t *asset)
{
    size_t samples = asset->len / 2u;
    size_t offset = 0;
    while (offset < samples) {
        secure_zero(player->scratch, sizeof(player->scratch));
        size_t chunk = samples - offset;
        if (chunk > LM_AUDIO_FRAME_SAMPLES) {
            chunk = LM_AUDIO_FRAME_SAMPLES;
        }
        for (size_t i = 0; i < chunk; i++) {
            size_t byte = (offset + i) * 2u;
            uint16_t v = (uint16_t)asset->data[byte] |
                         (uint16_t)((uint16_t)asset->data[byte + 1] << 8);
            player->scratch[i] = (int16_t)v;
        }
        lm_err_t err = player->enqueue_frame(player->ctx, player->scratch);
        secure_zero(player->scratch, sizeof(player->scratch));
        if (err != LM_OK) {
            return err;
        }
        offset += chunk;
    }
    return LM_OK;
}

lm_err_t lm_digit_assets_player_sink(void *ctx,
                                     const lm_digit_prompt_token_t *token)
{
    lm_digit_assets_player_t *player = (lm_digit_assets_player_t *)ctx;
    if (player == NULL || token == NULL || !player->ready ||
        player->route_fn == NULL || player->enqueue_frame == NULL ||
        player->pause == NULL) {
        return LM_ERR_NOT_SUPPORTED;
    }
    /* Private glasses route only, re-sampled before every token.
     * There is no phone-speaker fallback value to select; any other
     * sampled route stops delivery with the sinks untouched, and the
     * digit-prompt layer aborts the attempt. Never log the digit. */
    if (!lm_audio_route_is_private(player->route_fn(player->ctx))) {
        secure_zero(player->scratch, sizeof(player->scratch));
        return LM_ERR_INVALID;
    }

    lm_err_t err = LM_OK;
    switch (token->kind) {
    case LM_DIGIT_PROMPT_TOKEN_DIGIT: {
        const lm_digit_asset_t *asset =
            lm_digit_assets_find(player->manifest, token->digit);
        if (asset == NULL || asset->data == NULL ||
            (asset->len % 2u) != 0 ||
            asset->len < LM_DIGIT_ASSETS_MIN_BYTES ||
            asset->len > LM_DIGIT_ASSETS_MAX_BYTES) {
            /* Manifest mutated after validation, or a bad token:
             * refuse rather than speak a wrong digit. */
            secure_zero(player->scratch, sizeof(player->scratch));
            return LM_ERR_CORRUPT;
        }
        err = play_digit(player, asset);
        break;
    }
    case LM_DIGIT_PROMPT_TOKEN_GROUP_PAUSE:
    case LM_DIGIT_PROMPT_TOKEN_END:
        break; /* pacing only, handled below */
    default:
        secure_zero(player->scratch, sizeof(player->scratch));
        return LM_ERR_INVALID;
    }
    if (err == LM_OK && token->pause_after_ms > 0) {
        err = player->pause(player->ctx, token->pause_after_ms);
    }
    secure_zero(player->scratch, sizeof(player->scratch));
    return err;
}
