/*
 * Host proof for the production Opus backend adapter
 * (components/lm_core/src/lm_opus_backend.c) against a system
 * libopus, when one is installed. This is the same translation
 * unit ESP-IDF will build once a verified component is pinned
 * (docs/opus-backend.md); here it links the host library instead.
 * Built only when the libopus header + -lopus are present (see
 * Makefile / CMakeLists.txt); otherwise skipped loudly. The
 * fake-backend tests in test_audio_codec_pairing.c remain the
 * always-available boundary proof, and this binary is the only
 * host target that defines LM_OPUS_USE_COMPONENT -- a machine
 * with libopus installed still ships the fail-closed stub in
 * every other binary.
 *
 * What this proves: the adapter creates encoder/decoder at the
 * validated operating point (16 kHz mono, 20 ms, 24 kbit/s, VoIP,
 * DTX/FEC off), encodes one frame to a legal packet, decodes it
 * back to exactly one frame, and honours mute/disconnect/zeroize
 * through the lm_audio_codec boundary. What it does NOT prove:
 * ESP32-S3 CPU/RAM, speech quality, or any registry component --
 * those are the bench gates in docs/opus-backend.md.
 */
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "../components/lm_core/src/lm_opus_backend.h"
#include "lm_audio_codec.h"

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

/* 440 Hz sine at moderate level: speech-like enough that the
 * encoder must emit a real packet, deterministic on every host. */
static void fill_tone(int16_t pcm[LM_AUDIO_FRAME_SAMPLES], int frame)
{
    for (size_t i = 0; i < LM_AUDIO_FRAME_SAMPLES; i++) {
        double t = (double)(frame * (int)LM_AUDIO_FRAME_SAMPLES + (int)i) /
                   (double)LM_AUDIO_SAMPLE_RATE_HZ;
        pcm[i] = (int16_t)(8000.0 * sin(2.0 * 3.141592653589793 * 440.0 * t));
    }
}

int main(void)
{
    /* This binary opted in and linked libopus: backend available. */
    CHECK(lm_opus_backend_available());
    CHECK(lm_audio_codec_opus_component_available());

    lm_audio_codec_t codec;
    memset(&codec, 0, sizeof(codec));
    lm_audio_codec_config_t config = lm_audio_codec_default_config();

    /* Opt-in is still required at runtime: availability alone
     * never enables Opus. */
    CHECK(lm_audio_codec_init_opus_builtin(&codec, &config, false) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(!codec.ready);

    CHECK(lm_audio_codec_init_opus_builtin(&codec, &config, true) ==
          LM_OK);
    CHECK(codec.ready && codec.kind == LM_AUDIO_CODEC_KIND_OPUS);
    CHECK(codec.opus_state.initialized);
    CHECK(codec.opus_state.encoder != NULL);
    CHECK(codec.opus_state.decoder != NULL);
    CHECK(codec.opus_state.config.bitrate_bps == 24000u);
    CHECK(codec.opus_state.config.sample_rate_hz == 16000u);

    int16_t pcm[LM_AUDIO_FRAME_SAMPLES];
    uint8_t packet[LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES];
    size_t packet_len = 0;

    /* Boot = muted: capture encode refuses even with a real codec. */
    fill_tone(pcm, 0);
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet,
                                      sizeof(packet), &packet_len) ==
          LM_ERR_MUTED);
    CHECK(packet_len == 0u);

    lm_audio_codec_set_muted(&codec, false);
    /* Encode several frames so the encoder leaves its warm-up
     * state; every packet must be a legal single Opus frame. */
    for (int frame = 0; frame < 10; frame++) {
        fill_tone(pcm, frame);
        CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet,
                                          sizeof(packet),
                                          &packet_len) == LM_OK);
        CHECK(packet_len >= 1u &&
              packet_len <= LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES);
    }

    /* Decode the last packet back to exactly one 20 ms frame with
     * non-silent content (lossy: exact samples are not expected). */
    int16_t out[LM_AUDIO_FRAME_SAMPLES];
    memset(out, 0, sizeof(out));
    CHECK(lm_audio_codec_decode_frame(&codec, packet, packet_len,
                                      out) == LM_OK);
    long energy = 0;
    for (size_t i = 0; i < LM_AUDIO_FRAME_SAMPLES; i++) {
        energy += out[i] < 0 ? -(long)out[i] : (long)out[i];
    }
    CHECK(energy > 0);

    /* Garbage packet: corrupt, output zeroized, instance survives. */
    uint8_t garbage[60];
    memset(garbage, 0xFF, sizeof(garbage));
    memset(out, 0x22, sizeof(out));
    lm_err_t err =
        lm_audio_codec_decode_frame(&codec, garbage, sizeof(garbage), out);
    CHECK(err == LM_ERR_CORRUPT || err == LM_OK);
    if (err != LM_OK) {
        CHECK(all_zero(out, sizeof(out)));
        CHECK(codec.ready);
    }

    /* Mute stops capture encode, never playback decode. (Save the
     * good packet length first: a refused encode zeroes it.) */
    size_t good_packet_len = packet_len;
    lm_audio_codec_set_muted(&codec, true);
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet,
                                      sizeof(packet), &packet_len) ==
          LM_ERR_MUTED);
    CHECK(lm_audio_codec_decode_frame(&codec, packet, good_packet_len,
                                      out) == LM_OK);

    /* Disconnect kills both directions until a fresh init; the
     * fresh init builds new codec state. */
    lm_audio_codec_on_disconnect(&codec);
    CHECK(!codec.ready);
    CHECK(lm_audio_codec_decode_frame(&codec, packet, good_packet_len,
                                      out) == LM_ERR_NOT_SUPPORTED);
    CHECK(lm_audio_codec_init_opus_builtin(&codec, &config, true) ==
          LM_OK);
    lm_audio_codec_set_muted(&codec, false);
    fill_tone(pcm, 20);
    CHECK(lm_audio_codec_encode_frame(&codec, pcm, packet,
                                      sizeof(packet), &packet_len) ==
          LM_OK);

    /* Bench-alternative bitrates initialise too; a non-validated
     * bitrate refuses before any codec state is created. */
    config.bitrate_bps = 16000u;
    CHECK(lm_audio_codec_init_opus_builtin(&codec, &config, true) ==
          LM_OK);
    config.bitrate_bps = 32000u;
    CHECK(lm_audio_codec_init_opus_builtin(&codec, &config, true) ==
          LM_OK);
    config.bitrate_bps = 20000u;
    CHECK(lm_audio_codec_init_opus_builtin(&codec, &config, true) ==
          LM_ERR_INVALID);
    CHECK(!codec.ready);

    /* Deinit destroys codec state and zeroizes the instance. */
    config = lm_audio_codec_default_config();
    CHECK(lm_audio_codec_init_opus_builtin(&codec, &config, true) ==
          LM_OK);
    lm_audio_codec_deinit(&codec);
    CHECK(!codec.ready && codec.capture_blocked);
    CHECK(all_zero(&codec.opus_state, sizeof(codec.opus_state)));

    printf("opus-backend (system libopus): %d checks, %d failures\n",
           g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
