#include "board.h"

#include "board_config.h"
#include "button.h"
#include "mute.h"

static const lm_pin_assignment_t k_pin_table[] = {
    {"i2s-bclk", LM_PIN_I2S_BCLK, true},
    {"i2s-ws", LM_PIN_I2S_WS, true},
    {"mic-sd-inmp441", LM_PIN_MIC_SD, true},
    {"spk-din-max98357a", LM_PIN_SPK_DIN, true},
    {"button", LM_PIN_BUTTON, true},
    {"mute-sense", LM_PIN_MUTE_SENSE, true},
    {"spare-d7", LM_PIN_SPARE_D7, false},
    {"strapping-d2-avoid", LM_PIN_STRAPPING_D2, false},
    {"microsd-reserved-d8", LM_PIN_SD_RESERVED_0, false},
    {"microsd-reserved-d9", LM_PIN_SD_RESERVED_1, false},
    {"microsd-reserved-d10", LM_PIN_SD_RESERVED_2, false},
    {"onboard-pdm-mic-clk-never-use", LM_ONBOARD_PDM_MIC_CLK_GPIO, false},
    {"onboard-pdm-mic-data-never-use", LM_ONBOARD_PDM_MIC_DATA_GPIO, false},
    {"onboard-led-never-drive", LM_ONBOARD_LED_GPIO, false},
    /* Camera pins are assigned by the camera driver on demand. They are
     * listed unassigned here because they must be verified against the
     * Seeed schematic first (board_config.h); the uniqueness check below
     * still covers them. */
    {"cam-xclk-unverified", LM_CAM_PIN_XCLK, false},
    {"cam-siod-unverified", LM_CAM_PIN_SIOD, false},
    {"cam-sioc-unverified", LM_CAM_PIN_SIOC, false},
    {"cam-vsync-unverified", LM_CAM_PIN_VSYNC, false},
    {"cam-href-unverified", LM_CAM_PIN_HREF, false},
    {"cam-pclk-unverified", LM_CAM_PIN_PCLK, false},
    {"cam-d7-unverified", LM_CAM_PIN_D7, false},
    {"cam-d6-unverified", LM_CAM_PIN_D6, false},
    {"cam-d5-unverified", LM_CAM_PIN_D5, false},
    {"cam-d4-unverified", LM_CAM_PIN_D4, false},
    {"cam-d3-unverified", LM_CAM_PIN_D3, false},
    {"cam-d2-unverified", LM_CAM_PIN_D2, false},
    {"cam-d1-unverified", LM_CAM_PIN_D1, false},
    {"cam-d0-unverified", LM_CAM_PIN_D0, false},
};

const lm_pin_assignment_t *lm_board_pin_table(size_t *count_out)
{
    if (count_out != NULL) {
        *count_out = sizeof(k_pin_table) / sizeof(k_pin_table[0]);
    }
    return k_pin_table;
}

bool lm_board_pin_plan_valid(void)
{
    size_t count = 0;
    const lm_pin_assignment_t *table = lm_board_pin_table(&count);

    for (size_t i = 0; i < count; i++) {
        if (table[i].gpio < 0) {
            return false;
        }
        for (size_t j = i + 1; j < count; j++) {
            if (table[i].gpio == table[j].gpio) {
                return false; /* no pin may serve two functions */
            }
        }
    }

    /* Forbidden assignments, checked explicitly even though the table
     * above already encodes them: defence against a careless table edit. */
    for (size_t i = 0; i < count; i++) {
        if (!table[i].assigned) {
            continue;
        }
        int gpio = table[i].gpio;
        if (gpio == LM_PIN_STRAPPING_D2 || gpio == LM_PIN_SD_RESERVED_0 ||
            gpio == LM_PIN_SD_RESERVED_1 || gpio == LM_PIN_SD_RESERVED_2 ||
            gpio == LM_ONBOARD_PDM_MIC_CLK_GPIO ||
            gpio == LM_ONBOARD_PDM_MIC_DATA_GPIO ||
            gpio == LM_ONBOARD_LED_GPIO) {
            return false;
        }
    }
    return LM_CAPTURE_LIGHT_PRESENT == 0 && LM_ONBOARD_PDM_MIC_ENABLED == 0 &&
           LM_LOCAL_MEDIA_STORAGE_ENABLED == 0;
}

lm_err_t lm_board_init(void)
{
#ifdef ESP_PLATFORM
    if (!lm_board_pin_plan_valid()) {
        return LM_ERR_INVALID;
    }
    lm_err_t err = lm_button_gpio_init();
    if (err != LM_OK) {
        return err;
    }
    return lm_mute_gpio_init();
    /* Deliberately nothing else: camera, I2S clocks, and radio stay off
     * until a deliberate action needs them. The onboard LED pin and the
     * onboard PDM mic pins are never configured. */
#else
    return LM_ERR_NOT_SUPPORTED;
#endif
}
