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
 */

lm_err_t lm_mic_start(bool muted); /* refuses when muted */
lm_err_t lm_mic_stop(void);
lm_err_t lm_mic_read(int16_t *samples, size_t count, size_t *read_out);
bool lm_mic_is_recording(void);

#endif /* LM_MIC_H */
