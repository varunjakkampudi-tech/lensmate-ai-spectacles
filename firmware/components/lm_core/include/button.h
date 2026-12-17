#ifndef LM_BUTTON_H
#define LM_BUTTON_H

#include <stdbool.h>
#include <stdint.h>

#include "lm_err.h"

/*
 * Button debounce + press classification: pure logic, host-testable.
 * Feed raw pin samples with a monotonic millisecond clock.
 *
 *   press < 600 ms            -> LM_BUTTON_SHORT (on release)
 *   600 ms <= press < 1500 ms -> LM_BUTTON_LONG (on release)
 *   press >= 1500 ms          -> LM_BUTTON_EXTRA_LONG (fires while held,
 *                                so video start is not delayed to release;
 *                                the later release emits nothing)
 *
 * A raw level must be stable for LM_BUTTON_DEBOUNCE_MS before it counts,
 * which rejects contact bounce. Press duration is measured from the
 * debounced press edge, so it understates physical press time by roughly
 * the debounce interval. TODO(bench): tune thresholds with the real switch
 * and real users; accidental-press behaviour must be measured, not assumed.
 */

#define LM_BUTTON_DEBOUNCE_MS 30u
#define LM_BUTTON_LONG_MS 600u
#define LM_BUTTON_EXTRA_LONG_MS 1500u

typedef enum {
    LM_BUTTON_NONE = 0,
    LM_BUTTON_SHORT,
    LM_BUTTON_LONG,
    LM_BUTTON_EXTRA_LONG
} lm_button_event_t;

typedef struct {
    bool stable_pressed;    /* debounced state */
    bool raw_pressed;       /* last raw sample */
    uint32_t raw_since_ms;  /* when raw last changed */
    uint32_t press_start_ms; /* debounced press edge time */
    bool extra_long_fired;
} lm_button_t;

void lm_button_init(lm_button_t *button);

/* Sample the raw level (true = pressed). Returns a classified event or
 * LM_BUTTON_NONE. Millisecond wraparound is handled by unsigned math. */
lm_button_event_t lm_button_sample(lm_button_t *button, bool pressed_raw,
                                   uint32_t now_ms);

/* Hardware side (ESP-IDF only; LM_ERR_NOT_SUPPORTED on host). */
lm_err_t lm_button_gpio_init(void);
bool lm_button_gpio_pressed(void); /* true = pressed; false on any error */

#endif /* LM_BUTTON_H */
