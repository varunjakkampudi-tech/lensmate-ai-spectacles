#include "mute.h"

#include "board_config.h"

#ifdef ESP_PLATFORM
#include "driver/gpio.h"
#endif

bool lm_mute_allows_recording(bool muted)
{
    return !muted;
}

lm_err_t lm_mute_gpio_init(void)
{
#ifdef ESP_PLATFORM
    gpio_config_t config = {
        .pin_bit_mask = 1ULL << LM_PIN_MUTE_SENSE,
        .mode = GPIO_MODE_INPUT,
        /* TODO(bench): pull direction depends on switch wiring; confirm
         * with a multimeter. Pull-up chosen so a disconnected sense wire
         * reads high; combined with LM_MUTE_SENSE_ACTIVE_LEVEL=1 that
         * fails closed (muted). Re-verify both together on the bench. */
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE, /* polled every loop iteration */
    };
    return gpio_config(&config) == ESP_OK ? LM_OK : LM_ERR_HW;
#else
    return LM_ERR_NOT_SUPPORTED;
#endif
}

bool lm_mute_is_muted(void)
{
#ifdef ESP_PLATFORM
    return gpio_get_level((gpio_num_t)LM_PIN_MUTE_SENSE) ==
           LM_MUTE_SENSE_ACTIVE_LEVEL;
#else
    return true; /* fail-closed on host */
#endif
}
