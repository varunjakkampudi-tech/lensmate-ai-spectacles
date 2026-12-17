#ifndef LM_BOARD_H
#define LM_BOARD_H

#include <stdbool.h>
#include <stddef.h>

#include "lm_err.h"

/* Board-level init and the pin-plan table. The table is pure data so host
 * tests can prove the invariants: no pin is assigned twice, the strapping
 * pin D2/GPIO3 is unused, microSD-reserved pins are unused, the onboard
 * PDM mic pins are unused, and the onboard LED pin is never driven. */

typedef struct {
    const char *name;
    int gpio;
    bool assigned; /* true = firmware configures/drives this pin */
} lm_pin_assignment_t;

const lm_pin_assignment_t *lm_board_pin_table(size_t *count_out);

/* True when the pin plan satisfies every invariant above. */
bool lm_board_pin_plan_valid(void);

/* Hardware side (ESP-IDF only; LM_ERR_NOT_SUPPORTED on host). Configures
 * button + mute-sense GPIOs only. Camera/I2S/radio init live in their own
 * modules and happen on demand, never at boot: sensors stay idle until a
 * deliberate action. */
lm_err_t lm_board_init(void);

#endif /* LM_BOARD_H */
