#include "mic.h"

#include "audio_bus.h"
#include "mute.h"

static bool s_recording = false;

lm_err_t lm_mic_start(bool muted)
{
    if (!lm_mute_allows_recording(muted)) {
        return LM_ERR_MUTED; /* refuse before touching the bus */
    }
    lm_err_t err = lm_audio_bus_start();
    if (err != LM_OK) {
        return err;
    }
    s_recording = true;
    return LM_OK;
}

lm_err_t lm_mic_stop(void)
{
    s_recording = false;
    /* TODO(bench): bus is shared with speaker; stopping it here assumes
     * half-duplex flows. Add reference counting if overlap is ever needed. */
    return lm_audio_bus_stop();
}

lm_err_t lm_mic_read(int16_t *samples, size_t count, size_t *read_out)
{
    if (!s_recording) {
        return LM_ERR_INVALID;
    }
    /* Caller must poll mute between reads and abort on mute-on; the
     * physical VDD cut means samples go silent, but the session must
     * still be discarded (state machine handles that). */
    return lm_audio_bus_read(samples, count, read_out);
}

bool lm_mic_is_recording(void)
{
    return s_recording;
}
