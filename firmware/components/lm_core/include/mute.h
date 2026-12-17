#ifndef LM_MUTE_H
#define LM_MUTE_H

#include <stdbool.h>

#include "lm_err.h"

/*
 * Physical microphone mute. The real guarantee is electrical: the slide
 * switch interrupts INMP441 VDD (hardware/bom.md). Firmware additionally
 * reads the mute-sense pin and refuses to start (or continue) any
 * recording while muted, so a muted press produces a clear refusal
 * instead of silent audio. Fail-closed: any read error reports muted.
 * The onboard Sense PDM microphone is never initialised (board_config.h),
 * so there is no second, always-powered mic path.
 */

/* Pure decision used by mic/state-machine glue. */
bool lm_mute_allows_recording(bool muted);

/* Hardware side (ESP-IDF only). */
lm_err_t lm_mute_gpio_init(void);
bool lm_mute_is_muted(void); /* true on host / on any error (fail-closed) */

#endif /* LM_MUTE_H */
