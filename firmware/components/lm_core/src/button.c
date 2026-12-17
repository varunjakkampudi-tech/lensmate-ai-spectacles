#include "button.h"

#include "board_config.h"

#ifdef ESP_PLATFORM
#include "driver/gpio.h"
#endif

void lm_button_init(lm_button_t *button)
{
    button->stable_pressed = false;
    button->raw_pressed = false;
    button->raw_since_ms = 0;
    button->press_start_ms = 0;
    button->extra_long_fired = false;
}

lm_button_event_t lm_button_sample(lm_button_t *button, bool pressed_raw,
                                   uint32_t now_ms)
{
    if (pressed_raw != button->raw_pressed) {
        button->raw_pressed = pressed_raw;
        button->raw_since_ms = now_ms;
    }

    /* Accept a new stable level only after the debounce interval. */
    if (button->raw_pressed != button->stable_pressed &&
        (uint32_t)(now_ms - button->raw_since_ms) >= LM_BUTTON_DEBOUNCE_MS) {
        button->stable_pressed = button->raw_pressed;
        if (button->stable_pressed) {
            button->press_start_ms = now_ms;
            button->extra_long_fired = false;
        } else {
            uint32_t held_ms = (uint32_t)(now_ms - button->press_start_ms);
            if (button->extra_long_fired) {
                return LM_BUTTON_NONE; /* already reported while held */
            }
            return held_ms >= LM_BUTTON_LONG_MS ? LM_BUTTON_LONG
                                                : LM_BUTTON_SHORT;
        }
    }

    /* Extra-long fires while still held so video start is not delayed. */
    if (button->stable_pressed && !button->extra_long_fired &&
        (uint32_t)(now_ms - button->press_start_ms) >=
            LM_BUTTON_EXTRA_LONG_MS) {
        button->extra_long_fired = true;
        return LM_BUTTON_EXTRA_LONG;
    }
    return LM_BUTTON_NONE;
}

lm_err_t lm_button_gpio_init(void)
{
#ifdef ESP_PLATFORM
    gpio_config_t config = {
        .pin_bit_mask = 1ULL << LM_PIN_BUTTON,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE, /* polled; TODO(bench): ISR if needed */
    };
    return gpio_config(&config) == ESP_OK ? LM_OK : LM_ERR_HW;
#else
    return LM_ERR_NOT_SUPPORTED;
#endif
}

bool lm_button_gpio_pressed(void)
{
#ifdef ESP_PLATFORM
    return gpio_get_level((gpio_num_t)LM_PIN_BUTTON) ==
           LM_BUTTON_PRESSED_LEVEL;
#else
    return false;
#endif
}
