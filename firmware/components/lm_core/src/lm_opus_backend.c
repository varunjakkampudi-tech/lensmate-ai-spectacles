#include "lm_opus_backend.h"

#include <string.h>

/*
 * Availability needs BOTH opt-in and the header (lm_opus_backend.h):
 *  - LM_OPUS_USE_COMPONENT is defined by nobody in committed build
 *    config today. The host test binary for a system libopus
 *    (firmware/host-tests/test_opus_backend.c) is the only target
 *    that opts in, mirroring the libsodium host binary. A machine
 *    that merely has libopus installed never gains a production
 *    backend, and firmware builds never need the component until
 *    the verification in docs/opus-backend.md is done and the
 *    pinned dependency lands in idf_component.yml.
 *  - The header must be reachable as <opus/opus.h> (upstream
 *    libopus install layout) or <opus.h> (some ESP-IDF components
 *    flatten the include dir). Which one the pinned component
 *    provides is part of that verification; accepting both here
 *    means the adapter does not need to change either way.
 * The component is deliberately NOT in CMake REQUIRES, so a build
 * without it still compiles and Opus fails closed at runtime with
 * LM_ERR_NOT_SUPPORTED instead of linking a substitute codec.
 */
#if defined(LM_OPUS_USE_COMPONENT) && LM_OPUS_USE_COMPONENT && \
    defined(__has_include)
#if __has_include(<opus/opus.h>)
#include <opus/opus.h>
#define LM_HAVE_OPUS 1
#elif __has_include(<opus.h>)
#include <opus.h>
#define LM_HAVE_OPUS 1
#endif
#endif
#ifndef LM_HAVE_OPUS
#define LM_HAVE_OPUS 0
#endif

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

#if LM_HAVE_OPUS

/*
 * The pipeline format is fixed (audio_frame.h): one 20 ms frame is
 * the only encode/decode quantum this adapter will ever pass to
 * libopus. If a future pipeline change broke that, fail the build,
 * not the wire.
 */
_Static_assert(LM_AUDIO_SAMPLE_RATE_HZ == 16000u,
               "Opus backend is validated for 16 kHz only");
_Static_assert(LM_AUDIO_CHANNELS == 1u, "Opus backend is mono only");
_Static_assert(LM_AUDIO_FRAME_SAMPLES == 320u,
               "Opus frame is 320 samples (20 ms at 16 kHz)");

bool lm_opus_backend_available(void)
{
    return true;
}

/* Destroy any libopus state and zeroize ours. Reset runs first so
 * encoder/decoder history (previous speech) is cleared through the
 * codec's own state-reset control before the memory is freed: the
 * libopus API exposes no way to scrub its internal buffers
 * directly, so reset-then-destroy is the strongest zeroize the
 * API allows. Our own struct is always fully zeroized. */
static void teardown(lm_audio_codec_opus_state_t *state)
{
    if (state->encoder != NULL) {
        (void)opus_encoder_ctl((OpusEncoder *)state->encoder,
                               OPUS_RESET_STATE);
        opus_encoder_destroy((OpusEncoder *)state->encoder);
    }
    if (state->decoder != NULL) {
        (void)opus_decoder_ctl((OpusDecoder *)state->decoder,
                               OPUS_RESET_STATE);
        opus_decoder_destroy((OpusDecoder *)state->decoder);
    }
    secure_zero(state, sizeof(*state));
}

static lm_err_t opus_backend_init(void *ctx,
                                  const lm_audio_codec_config_t *config)
{
    lm_audio_codec_opus_state_t *state =
        (lm_audio_codec_opus_state_t *)ctx;
    if (state == NULL || config == NULL) {
        return LM_ERR_INVALID;
    }
    /* The boundary already validated this; re-check so the adapter
     * is safe behind any caller, not just lm_audio_codec.c. */
    if (lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_OPUS,
                                       config) != LM_OK) {
        return LM_ERR_INVALID;
    }
    /* Re-init never leaks the previous session's codec state. */
    teardown(state);

    int opus_err = OPUS_OK;
    OpusEncoder *encoder = opus_encoder_create(
        (opus_int32)config->sample_rate_hz, (int)config->channels,
        OPUS_APPLICATION_VOIP, &opus_err);
    if (encoder == NULL || opus_err != OPUS_OK) {
        if (encoder != NULL) {
            opus_encoder_destroy(encoder);
        }
        secure_zero(state, sizeof(*state));
        return LM_ERR_HW;
    }
    state->encoder = encoder;

    /* Pin every validated operating-point field explicitly; never
     * rely on libopus defaults drifting between versions. DTX and
     * inband FEC stay off: local authenticated transfer, not RTP
     * (docs/audio-pipeline.md). Any failure tears everything down:
     * no half-created state survives init. */
    if (opus_encoder_ctl(encoder, OPUS_SET_BITRATE(
                                      (opus_int32)config->bitrate_bps)) !=
            OPUS_OK ||
        opus_encoder_ctl(encoder, OPUS_SET_COMPLEXITY(
                                      (opus_int32)config->complexity)) !=
            OPUS_OK ||
        opus_encoder_ctl(encoder, OPUS_SET_DTX(0)) != OPUS_OK ||
        opus_encoder_ctl(encoder, OPUS_SET_INBAND_FEC(0)) != OPUS_OK) {
        teardown(state);
        return LM_ERR_HW;
    }

    opus_err = OPUS_OK;
    OpusDecoder *decoder = opus_decoder_create(
        (opus_int32)config->sample_rate_hz, (int)config->channels,
        &opus_err);
    if (decoder == NULL || opus_err != OPUS_OK) {
        if (decoder != NULL) {
            opus_decoder_destroy(decoder);
        }
        teardown(state);
        return LM_ERR_HW;
    }
    state->decoder = decoder;
    state->config = *config;
    state->initialized = true;
    return LM_OK;
}

static lm_err_t opus_backend_encode(
    void *ctx, const int16_t pcm[LM_AUDIO_FRAME_SAMPLES],
    uint8_t *packet_out, size_t packet_cap, size_t *packet_len_out)
{
    lm_audio_codec_opus_state_t *state =
        (lm_audio_codec_opus_state_t *)ctx;
    if (packet_len_out != NULL) {
        *packet_len_out = 0;
    }
    if (state == NULL || pcm == NULL || packet_out == NULL ||
        packet_len_out == NULL || packet_cap == 0 ||
        packet_cap > LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES) {
        return LM_ERR_INVALID;
    }
    if (!state->initialized || state->encoder == NULL) {
        return LM_ERR_NOT_SUPPORTED;
    }
    /* Exactly one 20 ms frame in, one packet out. packet_cap is at
     * most the 1275-byte single-frame maximum (boundary-enforced,
     * re-checked above), so libopus can never be asked to write
     * past the caller's buffer. */
    opus_int32 written = opus_encode(
        (OpusEncoder *)state->encoder, pcm,
        (int)LM_AUDIO_FRAME_SAMPLES, packet_out, (opus_int32)packet_cap);
    if (written <= 0 ||
        (size_t)written > LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES) {
        /* DTX is off, so a 0/negative return is a codec failure,
         * never a "silence, send nothing" signal. Hand back a
         * zeroized buffer, not a partial packet. */
        secure_zero(packet_out, packet_cap);
        return LM_ERR_HW;
    }
    *packet_len_out = (size_t)written;
    return LM_OK;
}

static lm_err_t opus_backend_decode(
    void *ctx, const uint8_t *packet, size_t packet_len,
    int16_t pcm_out[LM_AUDIO_FRAME_SAMPLES], size_t *samples_out)
{
    lm_audio_codec_opus_state_t *state =
        (lm_audio_codec_opus_state_t *)ctx;
    if (samples_out != NULL) {
        *samples_out = 0;
    }
    if (state == NULL || packet == NULL || pcm_out == NULL ||
        samples_out == NULL || packet_len == 0 ||
        packet_len > LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES) {
        return LM_ERR_INVALID;
    }
    if (!state->initialized || state->decoder == NULL) {
        return LM_ERR_NOT_SUPPORTED;
    }
    /* frame_size is exactly one pipeline frame: a packet carrying
     * more than 20 ms is rejected by libopus
     * (OPUS_BUFFER_TOO_SMALL) instead of overflowing pcm_out, and
     * fec=0 because inband FEC is off at the operating point.
     * PLC (packet == NULL) is never requested: a lost packet is a
     * transport/session decision above this layer, not something
     * the codec invents audio for. */
    int decoded = opus_decode((OpusDecoder *)state->decoder, packet,
                              (opus_int32)packet_len, pcm_out,
                              (int)LM_AUDIO_FRAME_SAMPLES, 0);
    if (decoded < 0) {
        secure_zero(pcm_out, LM_AUDIO_FRAME_BYTES);
        return LM_ERR_CORRUPT; /* malformed/oversize peer packet */
    }
    /* Report the true count even when it is not a full frame: the
     * boundary (lm_audio_codec.c) poisons the instance on anything
     * but exactly LM_AUDIO_FRAME_SAMPLES, which is the fail-closed
     * response to a peer sending a different frame duration. */
    *samples_out = (size_t)decoded;
    return LM_OK;
}

static lm_err_t opus_backend_reset(void *ctx, bool capture, bool playback)
{
    lm_audio_codec_opus_state_t *state =
        (lm_audio_codec_opus_state_t *)ctx;
    if (state == NULL) {
        return LM_ERR_INVALID;
    }
    if (!state->initialized) {
        return LM_ERR_NOT_SUPPORTED;
    }
    /* Mute resets capture only (playback of an answer in progress
     * continues); disconnect/poison reset both. OPUS_RESET_STATE
     * clears the codec history so no previous speech colours the
     * next session's first frame. */
    lm_err_t err = LM_OK;
    if (capture && state->encoder != NULL &&
        opus_encoder_ctl((OpusEncoder *)state->encoder,
                         OPUS_RESET_STATE) != OPUS_OK) {
        err = LM_ERR_HW;
    }
    if (playback && state->decoder != NULL &&
        opus_decoder_ctl((OpusDecoder *)state->decoder,
                         OPUS_RESET_STATE) != OPUS_OK) {
        err = LM_ERR_HW;
    }
    return err;
}

static void opus_backend_deinit(void *ctx)
{
    lm_audio_codec_opus_state_t *state =
        (lm_audio_codec_opus_state_t *)ctx;
    if (state == NULL) {
        return;
    }
    teardown(state);
}

lm_err_t lm_opus_backend_make_ops(lm_audio_codec_opus_state_t *state,
                                  lm_audio_codec_ops_t *ops_out)
{
    if (ops_out != NULL) {
        secure_zero(ops_out, sizeof(*ops_out));
    }
    if (state == NULL || ops_out == NULL) {
        return LM_ERR_INVALID;
    }
    ops_out->ctx = state;
    ops_out->init = opus_backend_init;
    ops_out->encode = opus_backend_encode;
    ops_out->decode = opus_backend_decode;
    ops_out->reset = opus_backend_reset;
    ops_out->deinit = opus_backend_deinit;
    return LM_OK;
}

#else /* no libopus component: fail closed, never fall back */

bool lm_opus_backend_available(void)
{
    return false;
}

lm_err_t lm_opus_backend_make_ops(lm_audio_codec_opus_state_t *state,
                                  lm_audio_codec_ops_t *ops_out)
{
    if (ops_out != NULL) {
        secure_zero(ops_out, sizeof(*ops_out));
    }
    if (state != NULL) {
        /* A refused backend holds no state: scrub whatever the
         * caller left in the embedded storage. */
        secure_zero(state, sizeof(*state));
    }
    if (state == NULL || ops_out == NULL) {
        return LM_ERR_INVALID;
    }
    return LM_ERR_NOT_SUPPORTED;
}

#endif /* LM_HAVE_OPUS */
