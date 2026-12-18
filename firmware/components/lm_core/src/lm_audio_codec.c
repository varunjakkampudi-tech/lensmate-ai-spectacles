#include "lm_audio_codec.h"

#include <string.h>

#include "lm_opus_backend.h"

/* See lm_audio_codec.h and docs/audio-pipeline.md. PCM fallback is
 * real; Opus sits behind the vtable in lm_opus_backend.c (libopus
 * adapter, no vendored codec), compile-guarded and disabled by
 * default, so the built-in Opus path refuses until a verified
 * component is pinned and the build opts in (docs/opus-backend.md). */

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

lm_audio_codec_config_t lm_audio_codec_default_config(void)
{
    lm_audio_codec_config_t config;
    memset(&config, 0, sizeof(config));
    config.sample_rate_hz = LM_AUDIO_SAMPLE_RATE_HZ;
    config.channels = LM_AUDIO_CHANNELS;
    config.frame_ms = LM_AUDIO_FRAME_MS;
    config.bitrate_bps = LM_AUDIO_CODEC_OPUS_DEFAULT_BITRATE_BPS;
    config.complexity = LM_AUDIO_CODEC_OPUS_DEFAULT_COMPLEXITY;
    config.application = LM_AUDIO_CODEC_APPLICATION_VOIP;
    config.dtx_enabled = false;
    config.inband_fec_enabled = false;
    return config;
}

lm_err_t lm_audio_codec_validate_config(lm_audio_codec_kind_t kind,
                                        const lm_audio_codec_config_t *config)
{
    if (config == NULL) {
        return LM_ERR_INVALID;
    }
    /* The pipeline format is not negotiable at this boundary: one
     * clock domain, mono, shared 20 ms frame (audio_frame.h). */
    if (config->sample_rate_hz != LM_AUDIO_SAMPLE_RATE_HZ ||
        config->channels != LM_AUDIO_CHANNELS ||
        config->frame_ms != LM_AUDIO_FRAME_MS) {
        return LM_ERR_INVALID;
    }
    switch (kind) {
    case LM_AUDIO_CODEC_KIND_PCM_S16LE:
        return LM_OK; /* Opus-only fields are meaningless here */
    case LM_AUDIO_CODEC_KIND_OPUS:
        break;
    default:
        return LM_ERR_INVALID;
    }
    /* Provisional point + the two bench alternatives, nothing else
     * (docs/audio-pipeline.md "Quality risk"). */
    if (config->bitrate_bps != 16000u && config->bitrate_bps != 24000u &&
        config->bitrate_bps != 32000u) {
        return LM_ERR_INVALID;
    }
    if (config->complexity > 10u ||
        config->application != LM_AUDIO_CODEC_APPLICATION_VOIP ||
        config->dtx_enabled || config->inband_fec_enabled) {
        return LM_ERR_INVALID;
    }
    return LM_OK;
}

size_t lm_audio_codec_pcm_frame_bytes(const lm_audio_codec_config_t *config)
{
    if (lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_PCM_S16LE,
                                       config) != LM_OK) {
        return 0;
    }
    return LM_AUDIO_FRAME_BYTES;
}

size_t lm_audio_codec_target_packet_bytes(
    const lm_audio_codec_config_t *config)
{
    if (lm_audio_codec_validate_config(LM_AUDIO_CODEC_KIND_OPUS, config) !=
        LM_OK) {
        return 0;
    }
    /* bitrate * frame_ms / 8000, exact for the validated set:
     * 16k->40, 24k->60, 32k->80 bytes average. */
    return (size_t)(config->bitrate_bps * config->frame_ms / 8000u);
}

size_t lm_audio_codec_max_packet_bytes(lm_audio_codec_kind_t kind,
                                       const lm_audio_codec_config_t *config)
{
    if (lm_audio_codec_validate_config(kind, config) != LM_OK) {
        return 0;
    }
    return kind == LM_AUDIO_CODEC_KIND_OPUS
               ? LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES
               : LM_AUDIO_FRAME_BYTES;
}

static bool ops_complete(const lm_audio_codec_ops_t *ops)
{
    return ops != NULL && ops->init != NULL && ops->encode != NULL &&
           ops->decode != NULL && ops->reset != NULL &&
           ops->deinit != NULL;
}

static void zeroize_scratch(lm_audio_codec_t *codec)
{
    secure_zero(codec->scratch_pcm, sizeof(codec->scratch_pcm));
    secure_zero(codec->scratch_packet, sizeof(codec->scratch_packet));
}

/* Backend produced an impossible output: trust nothing it touched,
 * reset both directions, and require a fresh init. */
static lm_err_t poison(lm_audio_codec_t *codec)
{
    if (codec->kind == LM_AUDIO_CODEC_KIND_OPUS &&
        codec->ops.reset != NULL) {
        (void)codec->ops.reset(codec->ops.ctx, true, true);
    }
    zeroize_scratch(codec);
    codec->ready = false;
    codec->capture_blocked = true;
    return LM_ERR_CORRUPT;
}

lm_err_t lm_audio_codec_init(lm_audio_codec_t *codec,
                             const lm_audio_codec_params_t *params)
{
    if (codec == NULL) {
        return LM_ERR_INVALID;
    }
    /* Re-init of a live instance tears the old backend down first so
     * no encoder/decoder state leaks across configurations. */
    lm_audio_codec_deinit(codec);
    if (params == NULL) {
        return LM_ERR_INVALID;
    }
    lm_err_t err = lm_audio_codec_validate_config(params->kind,
                                                  &params->config);
    if (err != LM_OK) {
        return err;
    }
    if (params->kind == LM_AUDIO_CODEC_KIND_OPUS) {
        if (!params->opus_component_opted_in || !ops_complete(params->ops)) {
            /* Fail closed, never a silent PCM downgrade: the peer
             * negotiated Opus or it did not. */
            return LM_ERR_NOT_SUPPORTED;
        }
    } else if (params->ops != NULL) {
        return LM_ERR_INVALID; /* PCM is built-in; no vtable ambiguity */
    }

    codec->kind = params->kind;
    codec->config = params->config;
    codec->capture_blocked = true; /* boot = muted until sense read */
    if (params->kind == LM_AUDIO_CODEC_KIND_OPUS) {
        codec->ops = *params->ops;
        err = codec->ops.init(codec->ops.ctx, &codec->config);
        codec->backend_initialized = err == LM_OK;
        if (err != LM_OK) {
            secure_zero(codec, sizeof(*codec));
            codec->capture_blocked = true;
            return err;
        }
    }
    codec->ready = true;
    return LM_OK;
}

bool lm_audio_codec_opus_component_available(void)
{
    /*
     * The libsodium-style double gate lives in lm_opus_backend.c:
     * explicit opt-in macro AND the libopus header reachable.
     * Committed build config never opens the first gate today (no
     * verified ESP-IDF component is pinned yet,
     * docs/opus-backend.md), so this is false in every committed
     * build and the refusal below is the honest answer, not a
     * placeholder for a codec that secretly exists.
     */
    return lm_opus_backend_available();
}

lm_err_t lm_audio_codec_init_opus_builtin(
    lm_audio_codec_t *codec, const lm_audio_codec_config_t *config,
    bool opus_component_opted_in)
{
    if (codec == NULL || config == NULL) {
        return LM_ERR_INVALID;
    }
    lm_audio_codec_deinit(codec);
    if (!opus_component_opted_in ||
        !lm_audio_codec_opus_component_available()) {
        return LM_ERR_NOT_SUPPORTED;
    }
    /* Adapter compiled in and opted into: bind its vtable to the
     * state embedded in this instance and go through the same
     * init path (config validation, boot-muted, fail-closed) as
     * any other backend. lm_audio_codec_init deinitialises first,
     * which zeroizes the embedded state but does not move it, so
     * ops.ctx stays valid. */
    lm_audio_codec_ops_t ops;
    lm_err_t err = lm_opus_backend_make_ops(&codec->opus_state, &ops);
    if (err != LM_OK) {
        return err;
    }
    lm_audio_codec_params_t params;
    memset(&params, 0, sizeof(params));
    params.kind = LM_AUDIO_CODEC_KIND_OPUS;
    params.config = *config;
    params.ops = &ops;
    params.opus_component_opted_in = true;
    return lm_audio_codec_init(codec, &params);
}

lm_err_t lm_audio_codec_encode_frame(
    lm_audio_codec_t *codec, const int16_t pcm[LM_AUDIO_FRAME_SAMPLES],
    uint8_t *packet_out, size_t packet_cap, size_t *packet_len_out)
{
    if (packet_len_out != NULL) {
        *packet_len_out = 0;
    }
    if (codec == NULL || pcm == NULL || packet_out == NULL ||
        packet_len_out == NULL) {
        return LM_ERR_INVALID;
    }
    if (!codec->ready) {
        return LM_ERR_NOT_SUPPORTED;
    }
    if (codec->capture_blocked) {
        /* Muted: refuse before touching the backend or the buffer.
         * The physical switch already cut mic VDD; this is the
         * firmware second layer (docs/audio-pipeline.md). */
        return LM_ERR_MUTED;
    }
    size_t max_packet = lm_audio_codec_max_packet_bytes(codec->kind,
                                                        &codec->config);
    if (max_packet == 0 || packet_cap < max_packet) {
        return LM_ERR_INVALID; /* undersized buffer: write nothing */
    }

    if (codec->kind == LM_AUDIO_CODEC_KIND_PCM_S16LE) {
        /* Explicit little-endian, never a struct cast: the WAV/PCM
         * fallback format is s16le regardless of host endianness. */
        for (size_t i = 0; i < LM_AUDIO_FRAME_SAMPLES; i++) {
            uint16_t v = (uint16_t)pcm[i];
            packet_out[2 * i] = (uint8_t)(v & 0xFFu);
            packet_out[2 * i + 1] = (uint8_t)(v >> 8);
        }
        *packet_len_out = LM_AUDIO_FRAME_BYTES;
        return LM_OK;
    }

    size_t packet_len = 0;
    lm_err_t err = codec->ops.encode(codec->ops.ctx, pcm, packet_out,
                                     packet_cap, &packet_len);
    if (err != LM_OK) {
        secure_zero(packet_out, packet_cap);
        return err;
    }
    if (packet_len == 0 || packet_len > packet_cap ||
        packet_len > LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES) {
        secure_zero(packet_out, packet_cap);
        return poison(codec);
    }
    *packet_len_out = packet_len;
    return LM_OK;
}

lm_err_t lm_audio_codec_decode_frame(
    lm_audio_codec_t *codec, const uint8_t *packet, size_t packet_len,
    int16_t pcm_out[LM_AUDIO_FRAME_SAMPLES])
{
    if (pcm_out != NULL) {
        secure_zero(pcm_out, LM_AUDIO_FRAME_BYTES);
    }
    if (codec == NULL || packet == NULL || pcm_out == NULL) {
        return LM_ERR_INVALID;
    }
    if (!codec->ready) {
        return LM_ERR_NOT_SUPPORTED;
    }
    /* Deliberately no capture_blocked check: mic mute stops capture,
     * not playback (lm_audio_task.h). */

    if (codec->kind == LM_AUDIO_CODEC_KIND_PCM_S16LE) {
        if (packet_len != LM_AUDIO_FRAME_BYTES) {
            return LM_ERR_INVALID;
        }
        for (size_t i = 0; i < LM_AUDIO_FRAME_SAMPLES; i++) {
            uint16_t v = (uint16_t)packet[2 * i] |
                         (uint16_t)((uint16_t)packet[2 * i + 1] << 8);
            pcm_out[i] = (int16_t)v;
        }
        return LM_OK;
    }

    if (packet_len == 0 ||
        packet_len > LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES) {
        return LM_ERR_INVALID;
    }
    size_t samples = 0;
    lm_err_t err = codec->ops.decode(codec->ops.ctx, packet, packet_len,
                                     pcm_out, &samples);
    if (err != LM_OK) {
        secure_zero(pcm_out, LM_AUDIO_FRAME_BYTES);
        return err;
    }
    if (samples != LM_AUDIO_FRAME_SAMPLES) {
        secure_zero(pcm_out, LM_AUDIO_FRAME_BYTES);
        return poison(codec);
    }
    return LM_OK;
}

void lm_audio_codec_set_muted(lm_audio_codec_t *codec, bool muted)
{
    if (codec == NULL) {
        return;
    }
    codec->capture_blocked = muted;
    if (muted) {
        /* Capture-side zeroize only. Playback state is untouched so
         * an answer in progress keeps playing (existing policy). */
        if (codec->ready && codec->kind == LM_AUDIO_CODEC_KIND_OPUS &&
            codec->ops.reset != NULL) {
            (void)codec->ops.reset(codec->ops.ctx, true, false);
        }
        zeroize_scratch(codec);
    }
    /* Unmute clears the block and nothing else: no auto-resume. */
}

void lm_audio_codec_on_disconnect(lm_audio_codec_t *codec)
{
    if (codec == NULL) {
        return;
    }
    if (codec->kind == LM_AUDIO_CODEC_KIND_OPUS &&
        codec->ops.reset != NULL && codec->ready) {
        (void)codec->ops.reset(codec->ops.ctx, true, true);
    }
    zeroize_scratch(codec);
    codec->ready = false;
    codec->capture_blocked = true;
}

void lm_audio_codec_deinit(lm_audio_codec_t *codec)
{
    if (codec == NULL) {
        return;
    }
    if (codec->kind == LM_AUDIO_CODEC_KIND_OPUS &&
        codec->ops.deinit != NULL && codec->backend_initialized) {
        codec->ops.deinit(codec->ops.ctx);
    }
    secure_zero(codec, sizeof(*codec));
    codec->capture_blocked = true;
}
