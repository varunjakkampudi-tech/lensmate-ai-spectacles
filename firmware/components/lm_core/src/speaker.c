#include "speaker.h"

#include "audio_bus.h"

static bool s_playing = false;

void lm_speaker_apply_gain(int16_t *samples, size_t count,
                           unsigned gain_percent)
{
    if (samples == NULL) {
        return;
    }
    if (gain_percent > LM_SPEAKER_MAX_GAIN_PERCENT) {
        gain_percent = LM_SPEAKER_MAX_GAIN_PERCENT; /* hard cap */
    }
    for (size_t i = 0; i < count; i++) {
        int32_t scaled = ((int32_t)samples[i] * (int32_t)gain_percent) / 100;
        if (scaled > 32767) {
            scaled = 32767;
        } else if (scaled < -32768) {
            scaled = -32768;
        }
        samples[i] = (int16_t)scaled;
    }
}

lm_err_t lm_speaker_start(void)
{
    lm_err_t err = lm_audio_bus_start();
    if (err != LM_OK) {
        return err;
    }
    s_playing = true;
    return LM_OK;
}

lm_err_t lm_speaker_stop(void)
{
    s_playing = false;
    /* TODO(bench): flush/zero-fill before stop to avoid amp pop; shared
     * bus stop assumes half-duplex flows (see mic.c). */
    return lm_audio_bus_stop();
}

lm_err_t lm_speaker_write(const int16_t *samples, size_t count,
                          size_t *written_out)
{
    if (!s_playing) {
        return LM_ERR_INVALID;
    }
    return lm_audio_bus_write(samples, count, written_out);
}

bool lm_speaker_is_playing(void)
{
    return s_playing;
}
