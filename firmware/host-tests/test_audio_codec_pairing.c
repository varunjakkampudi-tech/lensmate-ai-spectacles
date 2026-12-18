/*
 * Host tests for the audio codec boundary (lm_audio_codec), the
 * pairing-window gesture machine (lm_pairing_gesture), and the digit
 * asset manifest/player (lm_digit_assets). Pure logic with fakes:
 * no Opus component, no recorded assets, no hardware is exercised.
 */
#include <stdio.h>
#include <string.h>

#include "../components/lm_core/src/lm_opus_backend.h"
#include "lm_audio_codec.h"
#include "lm_digit_assets.h"
#include "lm_digit_prompt.h"
#include "lm_pairing_gesture.h"
#include "test_audio_codec_pairing.h"

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        g_checks++;                                                        \
        if (!(cond)) {                                                     \
            g_failures++;                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
        }                                                                  \
    } while (0)

static bool all_zero(const void *ptr, size_t len)
{
    const uint8_t *p = (const uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        if (p[i] != 0) {
            return false;
        }
    }
    return true;
}

/* ---- fake Opus backend ---------------------------------------------- */

typedef struct {
    int init_calls;
    int encode_calls;
    int decode_calls;
    int reset_capture_calls;
    int reset_playback_calls;
    int deinit_calls;
    lm_audio_codec_config_t seen_config;
    lm_err_t init_err;
    lm_err_t encode_err;
    lm_err_t decode_err;
    size_t encode_len; /* 0 = report target size */
    size_t decode_samples;
} fake_opus_t;

static lm_err_t fake_opus_init(void *ctx,
                               const lm_audio_codec_config_t *config)
{
    fake_opus_t *fake = (fake_opus_t *)ctx;
    fake->init_calls++;
    fake->seen_config = *config;
    return fake->init_err;
}

static lm_err_t fake_opus_encode(void *ctx,
                                 const int16_t pcm[LM_AUDIO_FRAME_SAMPLES],
                                 uint8_t *packet_out, size_t packet_cap,
                                 size_t *packet_len_out)
{
    fake_opus_t *fake = (fake_opus_t *)ctx;
    fake->encode_calls++;
    if (fake->encode_err != LM_OK) {
        packet_out[0] = 0xAB; /* module must zeroize on error */
        return fake->encode_err;
    }
    size_t len = fake->encode_len != 0
                     ? fake->encode_len
                     : LM_AUDIO_CODEC_OPUS_TARGET_PACKET_BYTES;
    size_t writable = len < packet_cap ? len : packet_cap;
    for (size_t i = 0; i < writable; i++) {
        packet_out[i] = (uint8_t)(pcm[i % LM_AUDIO_FRAME_SAMPLES] & 0xFF);
    }
    *packet_len_out = len; /* may lie past cap: module must catch it */
    return LM_OK;
}

static lm_err_t fake_opus_decode(void *ctx, const uint8_t *packet,
                                 size_t packet_len,
                                 int16_t pcm_out[LM_AUDIO_FRAME_SAMPLES],
                                 size_t *samples_out)
{
    fake_opus_t *fake = (fake_opus_t *)ctx;
    (void)packet_len;
    fake->decode_calls++;
    if (fake->decode_err != LM_OK) {
        pcm_out[0] = 0x1234; /* module must zeroize on error */
        return fake->decode_err;
    }
    for (size_t i = 0; i < LM_AUDIO_FRAME_SAMPLES; i++) {
        pcm_out[i] = (int16_t)packet[0];
    }
    *samples_out = fake->decode_samples != 0 ? fake->decode_samples
                                             : LM_AUDIO_FRAME_SAMPLES;
    return LM_OK;
}

static lm_err_t fake_opus_reset(void *ctx, bool capture, bool playback)
{
    fake_opus_t *fake = (fake_opus_t *)ctx;
    if (capture) {
        fake->reset_capture_calls++;
    }
    if (playback) {
        fake->reset_playback_calls++;
    }
    return LM_OK;
}

static void fake_opus_deinit(void *ctx)
{
    ((fake_opus_t *)ctx)->deinit_calls++;
}

static lm_audio_codec_ops_t fake_ops(fake_opus_t *fake)
{
    lm_audio_codec_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.ctx = fake;
    ops.init = fake_opus_init;
    ops.encode = fake_opus_encode;
    ops.decode = fake_opus_decode;
    ops.reset = fake_opus_reset;
    ops.deinit = fake_opus_deinit;
    return ops;
}

static lm_audio_codec_params_t opus_params(const lm_audio_codec_ops_t *ops,
                                           bool opted_in)
{
    lm_audio_codec_params_t params;
    memset(&params, 0, sizeof(params));
    params.kind = LM_AUDIO_CODEC_KIND_OPUS;
    params.config = lm_audio_codec_default_config();
    params.ops = ops;
    params.opus_component_opted_in = opted_in;
    return params;
}

/* ---- codec config + selection --------------------------------------- */

static void test_codec_config_validation(void)
{
    lm_audio_codec_config_t config = lm_audio_codec_default_config();
    CHECK(config.sample_rate_hz == 16000u);
    CHECK(config.channels == 1);
    CHECK(config.frame_ms == 20);
    CHECK(config.bitrate_bps == 24000u);
    CHECK(!config.dtx_enabled && !config.inband_fec_enabled);
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_OPUS,
                                         &config) == LM_OK);
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_PCM_S16LE,
                                         &config) == LM_OK);
    CHECK(lm_audio_codec_pcm_frame_bytes(&config) == 640u);
    CHECK(lm_audio_codec_target_packet_bytes(&config) == 60u);
    CHECK(lm_audio_codec_max_packet_bytes(LM_AUDIO_CODEC_KIND_OPUS,
                                          &config) == 1275u);
    CHECK(lm_audio_codec_max_packet_bytes(LM_AUDIO_CODEC_KIND_PCM_S16LE,
                                          &config) == 640u);

    /* Bench alternatives are the only other bitrates allowed. */
    config.bitrate_bps = 16000u;
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_OPUS,
                                         &config) == LM_OK);
    CHECK(lm_audio_codec_target_packet_bytes(&config) == 40u);
    config.bitrate_bps = 32000u;
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_OPUS,
                                         &config) == LM_OK);
    CHECK(lm_audio_codec_target_packet_bytes(&config) == 80u);
    config.bitrate_bps = 20000u;
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_OPUS,
                                         &config) == LM_ERR_INVALID);
    CHECK(lm_audio_codec_target_packet_bytes(&config) == 0u);

    config = lm_audio_codec_default_config();
    config.sample_rate_hz = 48000u;
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_OPUS,
                                         &config) == LM_ERR_INVALID);
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_PCM_S16LE,
                                         &config) == LM_ERR_INVALID);
    config = lm_audio_codec_default_config();
    config.channels = 2;
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_OPUS,
                                         &config) == LM_ERR_INVALID);
    config = lm_audio_codec_default_config();
    config.frame_ms = 10;
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_OPUS,
                                         &config) == LM_ERR_INVALID);
    config = lm_audio_codec_default_config();
    config.complexity = 11;
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_OPUS,
                                         &config) == LM_ERR_INVALID);
    config = lm_audio_codec_default_config();
    config.dtx_enabled = true;
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_OPUS,
                                         &config) == LM_ERR_INVALID);
    config = lm_audio_codec_default_config();
    config.inband_fec_enabled = true;
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_OPUS,
                                         &config) == LM_ERR_INVALID);
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_NONE,
                                         &config) == LM_ERR_INVALID);
    CHECK(lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_OPUS, NULL) ==
          LM_ERR_INVALID);
}

static void test_codec_opus_fail_closed_selection(void)
{
    fake_opus_t fake;
    memset(&fake, 0, sizeof(fake));
    lm_audio_codec_ops_t ops = fake_ops(&fake);
    lm_audio_codec_t codec;
    memset(&codec, 0, sizeof(codec));

    /* No component integrated: built-in path refuses, honestly. */
    CHECK(!lm_audio_codec_opus_component_available());
    lm_audio_codec_config_t config = lm_audio_codec_default_config();
    CHECK(lm_audio_codec_init_opus_builtin(&codec, &config, true) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(lm_audio_codec_init_opus_builtin(&codec, &config, false) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(!codec.ready);

    /* Ops supplied but not opted in: refuse, backend untouched, and
     * crucially no silent PCM downgrade (instance not ready). */
    lm_audio_codec_params_t params = opus_params(&ops, false);
    CHECK(lm_audio_codec_init(&codec, &params) == LM_ERR_NOT_SUPPORTED);
    CHECK(!codec.ready && fake.init_calls == 0);

    /* Opted in but no/incomplete vtable: refuse. */
    params = opus_params(NULL, true);
    CHECK(lm_audio_codec_init(&codec, &params) == LM_ERR_NOT_SUPPORTED);
    lm_audio_codec_ops_t incomplete = ops;
    incomplete.reset = NULL;
    params = opus_params(&incomplete, true);
    CHECK(lm_audio_codec_init(&codec, &params) == LM_ERR_NOT_SUPPORTED);
    CHECK(fake.init_calls == 0);

    /* PCM with a vtable is ambiguous: refuse. PCM alone is the
     * explicit fallback and works. */
    memset(&params, 0, sizeof(params));
    params.kind = LM_AUDIO_CODEC_KIND_PCM_S16LE;
    params.config = config;
    params.ops = &ops;
    CHECK(lm_audio_codec_init(&codec, &params) == LM_ERR_INVALID);
    params.ops = NULL;
    CHECK(lm_audio_codec_init(&codec, &params) == LM_OK);
    CHECK(codec.ready && codec.kind == LM_AUDIO_CODEC_KIND_PCM_S16LE);
    lm_audio_codec_deinit(&codec);
    CHECK(!codec.ready && codec.capture_blocked);
}

static void test_codec_pcm_fallback_and_mute(void)
{
    lm_audio_codec_t codec;
    memset(&codec, 0, sizeof(codec));
    lm_audio_codec_params_t params;
    memset(&params, 0, sizeof(params));
    params.kind = LM_AUDIO_CODEC_KIND_PCM_S16LE;
    params.config = lm_audio_codec_default_config();
    CHECK(lm_audio_codec_init(&codec, &params) == LM_OK);

    int16_t pcm[LM_AUDIO_FRAME_SAMPLES];
    for (size_t i = 0; i < LM_AUDIO_FRAME_SAMPLES; i++) {
        pcm[i] = (int16_t)((int)i - 160);
    }
    pcm[0] = -2; /* 0xFFFE -> FE FF little-endian */
    uint8_t packet[LM_AUDIO_FRAME_BYTES];
    size_t packet_len = 99;

    /* Boot = muted: capture encode refuses. */
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet, sizeof(packet),
                                      &packet_len) == LM_ERR_MUTED);
    CHECK(packet_len == 0u);

    lm_audio_codec_set_muted(&codec, false);
    /* Undersized buffer: refuse, write nothing. */
    memset(packet, 0x5A, sizeof(packet));
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet,
                                      sizeof(packet) - 1, &packet_len) ==
          LM_ERR_INVALID);
    CHECK(packet[0] == 0x5A && packet_len == 0u);

    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet, sizeof(packet),
                                      &packet_len) == LM_OK);
    CHECK(packet_len == LM_AUDIO_FRAME_BYTES);
    CHECK(packet[0] == 0xFE && packet[1] == 0xFF);

    int16_t out[LM_AUDIO_FRAME_SAMPLES];
    CHECK(lm_audio_codec_decode_frame(&codec, packet, packet_len, out) ==
          LM_OK);
    CHECK(memcmp(out, pcm, sizeof(pcm)) == 0);

    /* Wrong packet length: refuse with zeroized output. */
    memset(out, 0x11, sizeof(out));
    CHECK(lm_audio_codec_decode_frame(&codec, packet, packet_len - 2,
                                      out) == LM_ERR_INVALID);
    CHECK(all_zero(out, sizeof(out)));

    /* Mute stops capture encode, never playback decode. */
    lm_audio_codec_set_muted(&codec, true);
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet, sizeof(packet),
                                      &packet_len) == LM_ERR_MUTED);
    CHECK(lm_audio_codec_decode_frame(&codec, packet,
                                      LM_AUDIO_FRAME_BYTES, out) == LM_OK);
    CHECK(memcmp(out, pcm, sizeof(pcm)) == 0);

    /* Disconnect: both directions dead until fresh init. */
    lm_audio_codec_on_disconnect(&codec);
    lm_audio_codec_set_muted(&codec, false);
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet, sizeof(packet),
                                      &packet_len) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(lm_audio_codec_decode_frame(&codec, packet, packet_len, out) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(lm_audio_codec_init(&codec, &params) == LM_OK);
    lm_audio_codec_set_muted(&codec, false);
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet, sizeof(packet),
                                      &packet_len) == LM_OK);
    lm_audio_codec_deinit(&codec);
}

static void test_codec_opus_vtable_bounds_and_zeroize(void)
{
    fake_opus_t fake;
    memset(&fake, 0, sizeof(fake));
    lm_audio_codec_ops_t ops = fake_ops(&fake);
    lm_audio_codec_params_t params = opus_params(&ops, true);
    lm_audio_codec_t codec;
    memset(&codec, 0, sizeof(codec));
    CHECK(lm_audio_codec_init(&codec, &params) == LM_OK);
    CHECK(fake.init_calls == 1);
    CHECK(fake.seen_config.bitrate_bps == 24000u);
    CHECK(fake.seen_config.sample_rate_hz == 16000u);

    int16_t pcm[LM_AUDIO_FRAME_SAMPLES];
    memset(pcm, 0x07, sizeof(pcm));
    uint8_t packet[LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES];
    size_t packet_len = 0;

    /* Muted boot: backend untouched. */
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet, sizeof(packet),
                                      &packet_len) == LM_ERR_MUTED);
    CHECK(fake.encode_calls == 0);

    lm_audio_codec_set_muted(&codec, false);
    /* Buffer must hold the max packet, not just the 60-byte average. */
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet,
                                      sizeof(packet) - 1, &packet_len) ==
          LM_ERR_INVALID);
    CHECK(fake.encode_calls == 0);
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet, sizeof(packet),
                                      &packet_len) == LM_OK);
    CHECK(packet_len == 60u && fake.encode_calls == 1);

    int16_t out[LM_AUDIO_FRAME_SAMPLES];
    CHECK(lm_audio_codec_decode_frame(&codec, packet, packet_len, out) ==
          LM_OK);
    CHECK(fake.decode_calls == 1);
    /* Packet length bounds refuse before the backend. */
    CHECK(lm_audio_codec_decode_frame(&codec, packet, 0, out) ==
          LM_ERR_INVALID);
    CHECK(lm_audio_codec_decode_frame(
              &codec, packet, LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES + 1,
              out) == LM_ERR_INVALID);
    CHECK(fake.decode_calls == 1);

    /* Mute: capture reset + zeroize, playback decode continues. */
    memset(codec.scratch_packet, 0x33, sizeof(codec.scratch_packet));
    lm_audio_codec_set_muted(&codec, true);
    CHECK(fake.reset_capture_calls == 1);
    CHECK(fake.reset_playback_calls == 0);
    CHECK(all_zero(codec.scratch_packet, sizeof(codec.scratch_packet)));
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet, sizeof(packet),
                                      &packet_len) == LM_ERR_MUTED);
    CHECK(fake.encode_calls == 1);
    CHECK(lm_audio_codec_decode_frame(&codec, packet, 60, out) == LM_OK);

    /* Disconnect: both directions reset, instance dead. */
    lm_audio_codec_on_disconnect(&codec);
    CHECK(fake.reset_capture_calls == 2);
    CHECK(fake.reset_playback_calls == 1);
    CHECK(!codec.ready);
    CHECK(lm_audio_codec_decode_frame(&codec, packet, packet_len, out) ==
          LM_ERR_NOT_SUPPORTED);

    /* Backend encode error: propagates, output zeroized, not poisoned. */
    CHECK(lm_audio_codec_init(&codec, &params) == LM_OK);
    lm_audio_codec_set_muted(&codec, false);
    fake.encode_err = LM_ERR_HW;
    memset(packet, 0x44, sizeof(packet));
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet, sizeof(packet),
                                      &packet_len) == LM_ERR_HW);
    CHECK(all_zero(packet, sizeof(packet)));
    CHECK(codec.ready);
    fake.encode_err = LM_OK;

    /* Backend lies about length: poison + zeroize + reset both. */
    fake.encode_len = LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES + 1;
    int resets_before = fake.reset_capture_calls;
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet, sizeof(packet),
                                      &packet_len) == LM_ERR_CORRUPT);
    CHECK(!codec.ready && packet_len == 0u);
    CHECK(all_zero(packet, sizeof(packet)));
    CHECK(fake.reset_capture_calls == resets_before + 1);
    fake.encode_len = 0;

    /* Backend short decode: poison, output zeroized. */
    CHECK(lm_audio_codec_init(&codec, &params) == LM_OK);
    fake.decode_samples = LM_AUDIO_FRAME_SAMPLES - 1;
    memset(out, 0x22, sizeof(out));
    CHECK(lm_audio_codec_decode_frame(&codec, packet, 60, out) ==
          LM_ERR_CORRUPT);
    CHECK(all_zero(out, sizeof(out)));
    CHECK(!codec.ready);
    fake.decode_samples = 0;

    lm_audio_codec_deinit(&codec);
    CHECK(fake.deinit_calls >= 1);
}


static void test_codec_opus_backend_disabled_and_boundaries(void)
{
    /* Frame sizing is exact, not approximate: 16 kHz mono, 20 ms. */
    CHECK(LM_AUDIO_SAMPLE_RATE_HZ == 16000u);
    CHECK(LM_AUDIO_CHANNELS == 1u);
    CHECK(LM_AUDIO_FRAME_MS == 20u);
    CHECK(LM_AUDIO_FRAME_SAMPLES == 320u);
    CHECK(LM_AUDIO_FRAME_BYTES == 640u);
    CHECK(LM_AUDIO_CODEC_OPUS_TARGET_PACKET_BYTES == 60u);
    CHECK(LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES == 1275u);

    /* Built-in backend is disabled by default in this build (no
     * opt-in macro, no component): availability is false, making
     * ops refuses and zeroizes both outputs, and the embedded
     * state in a codec instance stays zero after a refused
     * built-in init. This is the fail-closed default the ESP-IDF
     * build ships until docs/opus-backend.md verification passes. */
    CHECK(!lm_opus_backend_available());
    CHECK(!lm_audio_codec_opus_component_available());
    lm_audio_codec_opus_state_t state;
    memset(&state, 0xA5, sizeof(state));
    lm_audio_codec_ops_t backend_ops;
    memset(&backend_ops, 0xA5, sizeof(backend_ops));
    CHECK(lm_opus_backend_make_ops(&state, &backend_ops) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(all_zero(&state, sizeof(state)));
    CHECK(all_zero(&backend_ops, sizeof(backend_ops)));
    CHECK(lm_opus_backend_make_ops(NULL, &backend_ops) ==
          LM_ERR_INVALID);
    CHECK(lm_opus_backend_make_ops(&state, NULL) == LM_ERR_INVALID);

    lm_audio_codec_t codec;
    memset(&codec, 0xA5, sizeof(codec));
    lm_audio_codec_config_t config = lm_audio_codec_default_config();
    CHECK(lm_audio_codec_init_opus_builtin(&codec, &config, true) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(!codec.ready && codec.capture_blocked);
    CHECK(all_zero(&codec.opus_state, sizeof(codec.opus_state)));
    CHECK(lm_audio_codec_init_opus_builtin(NULL, &config, true) ==
          LM_ERR_INVALID);
    CHECK(lm_audio_codec_init_opus_builtin(&codec, NULL, true) ==
          LM_ERR_INVALID);

    /* Fake backend at the exact boundaries: a maximum-size packet
     * is legal in both directions (the 60-byte average must never
     * become a de-facto cap that truncates VBR). */
    fake_opus_t fake;
    memset(&fake, 0, sizeof(fake));
    lm_audio_codec_ops_t ops = fake_ops(&fake);
    lm_audio_codec_params_t params = opus_params(&ops, true);
    memset(&codec, 0, sizeof(codec));
    CHECK(lm_audio_codec_init(&codec, &params) == LM_OK);
    lm_audio_codec_set_muted(&codec, false);
    int16_t pcm[LM_AUDIO_FRAME_SAMPLES];
    memset(pcm, 0x07, sizeof(pcm));
    uint8_t packet[LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES];
    size_t packet_len = 0;
    fake.encode_len = LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES;
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet,
                                      sizeof(packet), &packet_len) ==
          LM_OK);
    CHECK(packet_len == LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES);
    fake.encode_len = 0;
    int16_t out[LM_AUDIO_FRAME_SAMPLES];
    CHECK(lm_audio_codec_decode_frame(
              &codec, packet, LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES,
              out) == LM_OK);

    /* Mute zeroizes both scratch buffers and resets capture only;
     * unmute resets nothing and resumes nothing by itself. */
    memset(codec.scratch_pcm, 0x33, sizeof(codec.scratch_pcm));
    memset(codec.scratch_packet, 0x33, sizeof(codec.scratch_packet));
    int capture_resets = fake.reset_capture_calls;
    int playback_resets = fake.reset_playback_calls;
    lm_audio_codec_set_muted(&codec, true);
    CHECK(all_zero(codec.scratch_pcm, sizeof(codec.scratch_pcm)));
    CHECK(all_zero(codec.scratch_packet, sizeof(codec.scratch_packet)));
    CHECK(fake.reset_capture_calls == capture_resets + 1);
    CHECK(fake.reset_playback_calls == playback_resets);
    lm_audio_codec_set_muted(&codec, false);
    CHECK(fake.reset_capture_calls == capture_resets + 1);
    CHECK(fake.reset_playback_calls == playback_resets);

    /* Disconnect zeroizes both scratches, resets both directions,
     * and stops decode as well as encode until a fresh init. */
    memset(codec.scratch_pcm, 0x44, sizeof(codec.scratch_pcm));
    memset(codec.scratch_packet, 0x44, sizeof(codec.scratch_packet));
    lm_audio_codec_on_disconnect(&codec);
    CHECK(all_zero(codec.scratch_pcm, sizeof(codec.scratch_pcm)));
    CHECK(all_zero(codec.scratch_packet, sizeof(codec.scratch_packet)));
    CHECK(fake.reset_capture_calls == capture_resets + 2);
    CHECK(fake.reset_playback_calls == playback_resets + 1);
    CHECK(lm_audio_codec_decode_frame(&codec, packet, 60, out) ==
          LM_ERR_NOT_SUPPORTED);

    /* Backend decode error propagates, output zeroized, instance
     * not poisoned (a bad packet is not a lying backend). */
    CHECK(lm_audio_codec_init(&codec, &params) == LM_OK);
    fake.decode_err = LM_ERR_CORRUPT;
    memset(out, 0x22, sizeof(out));
    CHECK(lm_audio_codec_decode_frame(&codec, packet, 60, out) ==
          LM_ERR_CORRUPT);
    CHECK(all_zero(out, sizeof(out)));
    CHECK(codec.ready);
    fake.decode_err = LM_OK;

    /* Re-init tears the old backend down exactly once. */
    int deinit_before = fake.deinit_calls;
    int init_before = fake.init_calls;
    CHECK(lm_audio_codec_init(&codec, &params) == LM_OK);
    CHECK(fake.deinit_calls == deinit_before + 1);
    CHECK(fake.init_calls == init_before + 1);
    lm_audio_codec_deinit(&codec);
    CHECK(fake.deinit_calls == deinit_before + 2);
    CHECK(all_zero(&codec.opus_state, sizeof(codec.opus_state)));

    /* Backend init failure: no ready instance, no deinit owed for
     * state that never came up, encode/decode refuse. */
    fake.init_err = LM_ERR_HW;
    deinit_before = fake.deinit_calls;
    CHECK(lm_audio_codec_init(&codec, &params) == LM_ERR_HW);
    CHECK(!codec.ready && codec.capture_blocked);
    lm_audio_codec_deinit(&codec);
    CHECK(fake.deinit_calls == deinit_before);
    lm_audio_codec_set_muted(&codec, false);
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet,
                                      sizeof(packet), &packet_len) ==
          LM_ERR_NOT_SUPPORTED);
    fake.init_err = LM_OK;
}

/* ---- pairing gesture -------------------------------------------------- */

static lm_pairing_gesture_context_t permissive(void)
{
    lm_pairing_gesture_context_t context = {false, false, false};
    return context;
}

static void test_gesture_extra_long(void)
{
    lm_pairing_gesture_machine_t gesture;
    lm_pairing_gesture_init(&gesture, LM_PAIRING_GESTURE_KIND_EXTRA_LONG);
    lm_pairing_gesture_context_t context = permissive();

    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context,
                                  1000) == LM_PAIRING_GESTURE_NONE);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_LONG, &context,
                                  2000) == LM_PAIRING_GESTURE_NONE);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_EXTRA_LONG, &context,
                                  3000) ==
          LM_PAIRING_GESTURE_PHYSICAL_HOLD);
    /* Latched: held/repeated gesture cannot re-open or extend. */
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_EXTRA_LONG, &context,
                                  4000) == LM_PAIRING_GESTURE_NONE);
    /* Latch expires with the window; a fresh gesture works again. */
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_EXTRA_LONG, &context,
                                  3000 + LM_PAIRING_WINDOW_MS) ==
          LM_PAIRING_GESTURE_PHYSICAL_HOLD);
    /* Caller reset (window closed early) also re-arms. */
    lm_pairing_gesture_reset(&gesture);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_EXTRA_LONG, &context,
                                  70000) ==
          LM_PAIRING_GESTURE_PHYSICAL_HOLD);
}

static void test_gesture_context_refusals(void)
{
    lm_pairing_gesture_machine_t gesture;
    lm_pairing_gesture_init(&gesture, LM_PAIRING_GESTURE_KIND_EXTRA_LONG);

    lm_pairing_gesture_context_t context = permissive();
    context.connected = true; /* extra-long while connected = video */
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_EXTRA_LONG, &context,
                                  1000) == LM_PAIRING_GESTURE_NONE);
    context = permissive();
    context.bonded_session_active = true;
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_EXTRA_LONG, &context,
                                  2000) == LM_PAIRING_GESTURE_NONE);
    context = permissive();
    context.locked_out = true;
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_EXTRA_LONG, &context,
                                  3000) == LM_PAIRING_GESTURE_NONE);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_EXTRA_LONG, NULL,
                                  4000) == LM_PAIRING_GESTURE_NONE);
    /* Refusals do not latch: permissive context still opens. */
    context = permissive();
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_EXTRA_LONG, &context,
                                  5000) ==
          LM_PAIRING_GESTURE_PHYSICAL_HOLD);

    /* Unknown mapping kind never emits. */
    lm_pairing_gesture_init(&gesture, (lm_pairing_gesture_kind_t)99);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_EXTRA_LONG, &context,
                                  6000) == LM_PAIRING_GESTURE_NONE);
}

static void test_gesture_long_and_triple(void)
{
    lm_pairing_gesture_context_t context = permissive();
    lm_pairing_gesture_machine_t gesture;
    lm_pairing_gesture_init(&gesture, LM_PAIRING_GESTURE_KIND_LONG);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_EXTRA_LONG, &context,
                                  1000) == LM_PAIRING_GESTURE_NONE);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_LONG, &context,
                                  2000) ==
          LM_PAIRING_GESTURE_PHYSICAL_HOLD);

    lm_pairing_gesture_init(&gesture,
                            LM_PAIRING_GESTURE_KIND_TRIPLE_SHORT);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context,
                                  10000) == LM_PAIRING_GESTURE_NONE);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context,
                                  10500) == LM_PAIRING_GESTURE_NONE);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context,
                                  11000) ==
          LM_PAIRING_GESTURE_PHYSICAL_HOLD);

    /* Gap timeout: spaced pocket presses cannot accumulate. */
    lm_pairing_gesture_reset(&gesture);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context,
                                  20000) == LM_PAIRING_GESTURE_NONE);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context,
                                  20500) == LM_PAIRING_GESTURE_NONE);
    lm_pairing_gesture_poll(&gesture,
                            20500 + LM_PAIRING_GESTURE_TRIPLE_GAP_MS + 1);
    CHECK(gesture.state == LM_PAIRING_GESTURE_STATE_IDLE);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context,
                                  23000) == LM_PAIRING_GESTURE_NONE);

    /* Total span bound: gaps pass but the sequence is too slow, so
     * the third press restarts instead of completing. */
    lm_pairing_gesture_reset(&gesture);
    lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context, 40000);
    lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context, 41400);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context,
                                  42800) == LM_PAIRING_GESTURE_NONE);
    CHECK(gesture.presses == 1u);

    /* Wrong press and context change both break a sequence. */
    lm_pairing_gesture_reset(&gesture);
    lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context, 30000);
    lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context, 30500);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_LONG, &context,
                                  31000) == LM_PAIRING_GESTURE_NONE);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context,
                                  31500) == LM_PAIRING_GESTURE_NONE);
    lm_pairing_gesture_context_t connected = permissive();
    connected.connected = true;
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &connected,
                                  32000) == LM_PAIRING_GESTURE_NONE);
    CHECK(gesture.presses == 0u);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context,
                                  32500) == LM_PAIRING_GESTURE_NONE);
    CHECK(lm_pairing_gesture_feed(&gesture, LM_BUTTON_SHORT, &context,
                                  33000) == LM_PAIRING_GESTURE_NONE);
}

static void test_gesture_try_open_window_and_lockout(void)
{
    lm_pairing_t pairing;
    lm_pairing_init(&pairing);
    lm_pairing_gesture_machine_t gesture;
    lm_pairing_gesture_init(&gesture, LM_PAIRING_GESTURE_KIND_EXTRA_LONG);
    uint32_t actions = 99;

    /* Connected: no window. */
    CHECK(lm_pairing_gesture_try_open(&gesture, &pairing,
                                      LM_BUTTON_EXTRA_LONG, true, false,
                                      1000, &actions) == LM_ERR_INVALID);
    CHECK(pairing.state == LM_PAIRING_IDLE && actions == 0u);

    /* Disconnected deliberate gesture opens the 60 s window. */
    CHECK(lm_pairing_gesture_try_open(&gesture, &pairing,
                                      LM_BUTTON_EXTRA_LONG, false, false,
                                      2000, &actions) == LM_OK);
    CHECK(actions == LM_PAIRING_ACTION_OPEN_WINDOW);
    CHECK(pairing.state == LM_PAIRING_WINDOW_OPEN);
    CHECK(pairing.deadline_ms == 2000 + LM_PAIRING_WINDOW_MS);
    /* Second gesture inside the window does nothing. */
    CHECK(lm_pairing_gesture_try_open(&gesture, &pairing,
                                      LM_BUTTON_EXTRA_LONG, false, false,
                                      3000, &actions) == LM_ERR_INVALID);
    CHECK(pairing.deadline_ms == 2000 + LM_PAIRING_WINDOW_MS);

    /* Window expiry closes it; caller resets the gesture latch. */
    actions = lm_pairing_poll(&pairing, 2000 + LM_PAIRING_WINDOW_MS);
    CHECK(actions & LM_PAIRING_ACTION_CLOSE_WINDOW);
    CHECK(pairing.state == LM_PAIRING_IDLE);
    lm_pairing_gesture_reset(&gesture);

    /* Lockout: gesture refuses until the policy lockout expires. */
    pairing.state = LM_PAIRING_LOCKED_OUT;
    pairing.lockout_until_ms = 200000;
    pairing.consecutive_failures = 3;
    CHECK(lm_pairing_gesture_try_open(&gesture, &pairing,
                                      LM_BUTTON_EXTRA_LONG, false, false,
                                      100000, &actions) == LM_ERR_INVALID);
    CHECK(pairing.state == LM_PAIRING_LOCKED_OUT);
    CHECK(lm_pairing_gesture_try_open(&gesture, &pairing,
                                      LM_BUTTON_EXTRA_LONG, false, false,
                                      200000, &actions) == LM_OK);
    CHECK(pairing.state == LM_PAIRING_WINDOW_OPEN);
}

/* ---- digit assets ----------------------------------------------------- */

/* Deterministic test digest (NOT SHA-256): proves validation wiring,
 * not cryptography. Production injects the platform primitive. */
static lm_err_t fake_sha256(void *ctx, const uint8_t *data, size_t len,
                            uint8_t out[32])
{
    if (ctx != NULL && *(bool *)ctx) {
        return LM_ERR_HW; /* forced failure switch */
    }
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        hash = (hash ^ data[i]) * 16777619u;
    }
    for (size_t i = 0; i < 32; i++) {
        hash = hash * 16777619u ^ (uint32_t)(len + i);
        out[i] = (uint8_t)(hash >> 24);
    }
    return LM_OK;
}

static uint8_t g_asset_data[LM_DIGIT_ASSETS_DIGIT_COUNT]
                           [LM_DIGIT_ASSETS_MIN_BYTES];
static lm_digit_asset_t g_entries[LM_DIGIT_ASSETS_DIGIT_COUNT];

static lm_digit_assets_manifest_t make_manifest(void)
{
    for (size_t digit = 0; digit < LM_DIGIT_ASSETS_DIGIT_COUNT; digit++) {
        for (size_t i = 0; i < LM_DIGIT_ASSETS_MIN_BYTES; i += 2) {
            uint16_t sample = (uint16_t)(digit * 100 + 1);
            g_asset_data[digit][i] = (uint8_t)(sample & 0xFFu);
            g_asset_data[digit][i + 1] = (uint8_t)(sample >> 8);
        }
        g_entries[digit].digit = (uint8_t)digit;
        g_entries[digit].format = LM_DIGIT_ASSET_FORMAT_PCM_S16LE_16K_MONO;
        g_entries[digit].data = g_asset_data[digit];
        g_entries[digit].len = LM_DIGIT_ASSETS_MIN_BYTES;
        fake_sha256(NULL, g_entries[digit].data, g_entries[digit].len,
                    g_entries[digit].sha256);
    }
    lm_digit_assets_manifest_t manifest;
    manifest.version = LM_DIGIT_ASSETS_MANIFEST_VERSION;
    manifest.count = LM_DIGIT_ASSETS_DIGIT_COUNT;
    manifest.entries = g_entries;
    return manifest;
}

static void test_digit_manifest_validation(void)
{
    lm_digit_assets_manifest_t manifest = make_manifest();
    CHECK(lm_digit_assets_validate_manifest(&manifest, fake_sha256,
                                            NULL) == LM_OK);
    CHECK(lm_digit_assets_total_bytes(&manifest) ==
          LM_DIGIT_ASSETS_DIGIT_COUNT * LM_DIGIT_ASSETS_MIN_BYTES);
    CHECK(lm_digit_assets_digit_duration_ms(&g_entries[3]) ==
          LM_DIGIT_ASSETS_MIN_MS);
    CHECK(lm_digit_assets_find(&manifest, 7) == &g_entries[7]);
    CHECK(lm_digit_assets_find(&manifest, 10) == NULL);
    CHECK(lm_digit_assets_validate_manifest(&manifest, NULL, NULL) ==
          LM_ERR_INVALID);
    CHECK(lm_digit_assets_validate_manifest(NULL, fake_sha256, NULL) ==
          LM_ERR_INVALID);
    bool fail_hash = true;
    CHECK(lm_digit_assets_validate_manifest(&manifest, fake_sha256,
                                            &fail_hash) == LM_ERR_CORRUPT);

    manifest = make_manifest();
    manifest.version = 2;
    CHECK(lm_digit_assets_validate_manifest(&manifest, fake_sha256,
                                            NULL) == LM_ERR_CORRUPT);
    manifest = make_manifest();
    manifest.count = 9;
    CHECK(lm_digit_assets_validate_manifest(&manifest, fake_sha256,
                                            NULL) == LM_ERR_CORRUPT);
    manifest = make_manifest();
    g_entries[9].digit = 8; /* duplicate 8, missing 9 */
    CHECK(lm_digit_assets_validate_manifest(&manifest, fake_sha256,
                                            NULL) == LM_ERR_CORRUPT);
    manifest = make_manifest();
    g_entries[4].format = LM_DIGIT_ASSET_FORMAT_NONE;
    CHECK(lm_digit_assets_validate_manifest(&manifest, fake_sha256,
                                            NULL) == LM_ERR_CORRUPT);
    manifest = make_manifest();
    g_entries[4].len = LM_DIGIT_ASSETS_MIN_BYTES - 2;
    CHECK(lm_digit_assets_validate_manifest(&manifest, fake_sha256,
                                            NULL) == LM_ERR_CORRUPT);
    manifest = make_manifest();
    g_entries[4].len = LM_DIGIT_ASSETS_MAX_BYTES + 2;
    CHECK(lm_digit_assets_validate_manifest(&manifest, fake_sha256,
                                            NULL) == LM_ERR_CORRUPT);
    manifest = make_manifest();
    g_entries[4].len = LM_DIGIT_ASSETS_MIN_BYTES - 1; /* odd */
    CHECK(lm_digit_assets_validate_manifest(&manifest, fake_sha256,
                                            NULL) == LM_ERR_CORRUPT);
    manifest = make_manifest();
    g_entries[4].data = NULL;
    CHECK(lm_digit_assets_validate_manifest(&manifest, fake_sha256,
                                            NULL) == LM_ERR_CORRUPT);
    manifest = make_manifest();
    memset(g_entries[4].sha256, 0, 32);
    CHECK(lm_digit_assets_validate_manifest(&manifest, fake_sha256,
                                            NULL) == LM_ERR_CORRUPT);
    manifest = make_manifest();
    g_entries[4].sha256[0] ^= 0xFF; /* swapped/corrupt asset */
    CHECK(lm_digit_assets_validate_manifest(&manifest, fake_sha256,
                                            NULL) == LM_ERR_CORRUPT);
}

typedef struct {
    lm_audio_route_t route;
    int frames;
    int pauses;
    uint16_t last_pause_ms;
    int16_t first_sample;
    int16_t last_frame_tail;
    lm_err_t frame_err;
} fake_player_sink_t;

static lm_audio_route_t fake_route(void *ctx)
{
    return ((fake_player_sink_t *)ctx)->route;
}

static lm_err_t fake_enqueue(void *ctx,
                             const int16_t frame[LM_AUDIO_FRAME_SAMPLES])
{
    fake_player_sink_t *sink = (fake_player_sink_t *)ctx;
    if (sink->frames == 0) {
        sink->first_sample = frame[0];
    }
    sink->last_frame_tail = frame[LM_AUDIO_FRAME_SAMPLES - 1];
    sink->frames++;
    return sink->frame_err;
}

static lm_err_t fake_pause(void *ctx, uint16_t pause_ms)
{
    fake_player_sink_t *sink = (fake_player_sink_t *)ctx;
    sink->pauses++;
    sink->last_pause_ms = pause_ms;
    return LM_OK;
}

static lm_digit_assets_player_t make_player(
    const lm_digit_assets_manifest_t *manifest, fake_player_sink_t *sink)
{
    lm_digit_assets_player_t player;
    lm_digit_assets_player_init(&player, manifest, fake_sha256, NULL,
                                fake_route, fake_enqueue, fake_pause,
                                sink);
    return player;
}

static void test_digit_player_private_route_gate(void)
{
    lm_digit_assets_manifest_t manifest = make_manifest();
    fake_player_sink_t sink;
    memset(&sink, 0, sizeof(sink));
    sink.route = LM_AUDIO_ROUTE_GLASSES_PRIVATE;
    lm_digit_assets_player_t player = make_player(&manifest, &sink);
    CHECK(player.ready);

    lm_digit_prompt_token_t token;
    memset(&token, 0, sizeof(token));
    token.kind = LM_DIGIT_PROMPT_TOKEN_DIGIT;
    token.digit = 3;
    token.pause_after_ms = LM_DIGIT_PROMPT_DIGIT_GAP_MS;
    CHECK(lm_digit_assets_player_sink(&player, &token) == LM_OK);
    /* 2400 samples = 7 full frames + 160-sample tail, zero-padded. */
    CHECK(sink.frames == 8);
    CHECK(sink.first_sample == 301);
    CHECK(sink.last_frame_tail == 0);
    CHECK(sink.pauses == 1 &&
          sink.last_pause_ms == LM_DIGIT_PROMPT_DIGIT_GAP_MS);
    CHECK(all_zero(player.scratch, sizeof(player.scratch)));

    /* Group pause: pacing only, no frames. */
    token.kind = LM_DIGIT_PROMPT_TOKEN_GROUP_PAUSE;
    token.digit = 0xFF;
    token.pause_after_ms = LM_DIGIT_PROMPT_GROUP_PAUSE_MS;
    int frames_before = sink.frames;
    CHECK(lm_digit_assets_player_sink(&player, &token) == LM_OK);
    CHECK(sink.frames == frames_before && sink.pauses == 2);

    /* Non-private route: refuse, sinks untouched. No fallback. */
    token.kind = LM_DIGIT_PROMPT_TOKEN_DIGIT;
    token.digit = 3;
    sink.route = LM_AUDIO_ROUTE_NONE;
    CHECK(lm_digit_assets_player_sink(&player, &token) == LM_ERR_INVALID);
    sink.route = (lm_audio_route_t)99;
    CHECK(lm_digit_assets_player_sink(&player, &token) == LM_ERR_INVALID);
    CHECK(sink.frames == frames_before && sink.pauses == 2);

    /* Bad digit token and frame-sink failure both fail closed. */
    sink.route = LM_AUDIO_ROUTE_GLASSES_PRIVATE;
    token.digit = 10;
    CHECK(lm_digit_assets_player_sink(&player, &token) == LM_ERR_CORRUPT);
    token.digit = 3;
    sink.frame_err = LM_ERR_HW;
    CHECK(lm_digit_assets_player_sink(&player, &token) == LM_ERR_HW);
    CHECK(all_zero(player.scratch, sizeof(player.scratch)));
    sink.frame_err = LM_OK;

    /* Invalid manifest never arms the player. */
    manifest = make_manifest();
    g_entries[0].sha256[0] ^= 0xFF;
    lm_digit_assets_player_t bad = make_player(&manifest, &sink);
    CHECK(!bad.ready);
    CHECK(lm_digit_assets_player_sink(&bad, &token) ==
          LM_ERR_NOT_SUPPORTED);

    lm_digit_assets_player_reset(&player);
    CHECK(!player.ready);
    CHECK(lm_digit_assets_player_sink(&player, &token) ==
          LM_ERR_NOT_SUPPORTED);
}

static void test_digit_player_end_to_end_prompt(void)
{
    /* Gesture -> window -> code -> asset player on private route ->
     * dual confirmation opens the auth gate exactly once. */
    lm_digit_assets_manifest_t manifest = make_manifest();
    fake_player_sink_t sink;
    memset(&sink, 0, sizeof(sink));
    sink.route = LM_AUDIO_ROUTE_GLASSES_PRIVATE;
    lm_digit_assets_player_t player = make_player(&manifest, &sink);
    CHECK(player.ready);

    lm_digit_prompt_t prompt;
    lm_digit_prompt_init(&prompt);
    lm_pairing_gesture_machine_t gesture;
    lm_pairing_gesture_init(&gesture, LM_PAIRING_GESTURE_KIND_EXTRA_LONG);
    uint32_t actions = 0;
    CHECK(lm_pairing_gesture_try_open(&gesture, &prompt.pairing,
                                      LM_BUTTON_EXTRA_LONG, false, false,
                                      1000, &actions) == LM_OK);
    CHECK(lm_digit_prompt_begin_attempt(&prompt, "12345678", 2000,
                                        &actions) == LM_OK);
    CHECK(lm_digit_prompt_play(&prompt, LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                               lm_digit_assets_player_sink, &player, 3000,
                               &actions) == LM_OK);
    CHECK(actions == LM_PAIRING_ACTION_SPEAK_CODE);
    CHECK(sink.frames == 8 * 8); /* 8 digits x 8 frames */
    CHECK(sink.pauses == 9);     /* 8 digit gaps + group; end pause is 0 */
    CHECK(!lm_digit_prompt_auth_gate_open(&prompt));
    CHECK(lm_digit_prompt_button(&prompt, LM_BUTTON_SHORT, 4000,
                                 &actions) == LM_OK);
    CHECK(!lm_digit_prompt_auth_gate_open(&prompt));
    CHECK(lm_digit_prompt_phone_confirm(&prompt, true, 5000, &actions) ==
          LM_OK);
    CHECK(lm_digit_prompt_auth_gate_open(&prompt));
    CHECK(lm_digit_prompt_consume_auth_gate(&prompt) == LM_OK);
    CHECK(!lm_digit_prompt_auth_gate_open(&prompt));
    CHECK(lm_digit_prompt_consume_auth_gate(&prompt) ==
          LM_ERR_AUTH_FAILED);
}

int lm_test_audio_codec_pairing(void)
{
    g_checks = 0;
    g_failures = 0;
    test_codec_config_validation();
    test_codec_opus_fail_closed_selection();
    test_codec_pcm_fallback_and_mute();
    test_codec_opus_vtable_bounds_and_zeroize();
    test_codec_opus_backend_disabled_and_boundaries();
    test_gesture_extra_long();
    test_gesture_context_refusals();
    test_gesture_long_and_triple();
    test_gesture_try_open_window_and_lockout();
    test_digit_manifest_validation();
    test_digit_player_private_route_gate();
    test_digit_player_end_to_end_prompt();
    printf("audio-codec/pairing-gesture/digit-assets: %d checks, %d "
           "failures\n",
           g_checks, g_failures);
    return g_failures;
}
