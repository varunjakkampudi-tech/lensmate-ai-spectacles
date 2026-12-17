#ifndef LM_MIC_H
#define LM_MIC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lm_err.h"

/*
 * External INMP441 microphone. Recording starts only for a deliberate
 * question and only when the physical mute is off; lm_mic_start refuses
 * with LM_ERR_MUTED otherwise. The onboard Sense PDM mic is never used.
 *
 * Boundary: this module owns start/stop/refusal only. Framing, the
 * capture ring, codec and transport live above it (audio_frame.h,
 * docs/audio-pipeline.md); slot extraction lives below it (audio_bus).
 * Samples are int16 mono at LM_AUDIO_SAMPLE_RATE_HZ.
 *
 * Startup zeros: after an unmute the INMP441 outputs zeros for ~256 ms
 * (board_config.h LM_MIC_STARTUP_DISCARD_FRAMES). Priming/discarding
 * those frames without blocking the poll loop needs the future audio
 * task; until then a question started right after unmuting may lose its
 * head. TODO(bench): measure the real zero run, then implement priming
 * and a ready signal so the wearer is not recorded into silence.
 */

lm_err_t lm_mic_start(bool muted); /* refuses when muted */
lm_err_t lm_mic_stop(void);
lm_err_t lm_mic_read(int16_t *samples, size_t count, size_t *read_out);
bool lm_mic_is_recording(void);

#endif /* LM_MIC_H */
