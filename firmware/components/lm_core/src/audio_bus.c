#include "audio_bus.h"

#include "board_config.h"

#ifdef ESP_PLATFORM
#include "driver/i2s_std.h"
#include "esp_err.h"

/* One I2S peripheral, full duplex, shared BCLK/WS (see audio_bus.h).
 * TODO(bench): every value here is unverified on hardware: slot selection
 * (INMP441 L/R wiring), clock polarity, DMA buffer sizes vs latency and
 * underrun, MAX98357A gain and pop behaviour. */
static i2s_chan_handle_t s_tx = NULL;
static i2s_chan_handle_t s_rx = NULL;
#endif

lm_err_t lm_audio_bus_start(void)
{
#ifdef ESP_PLATFORM
    if (s_tx != NULL || s_rx != NULL) {
        return LM_OK; /* already running */
    }
    i2s_chan_config_t chan_config =
        I2S_CHANNEL_DEFAULT_CONFIG(I2S_NUM_0, I2S_ROLE_MASTER);
    if (i2s_new_channel(&chan_config, &s_tx, &s_rx) != ESP_OK) {
        s_tx = NULL;
        s_rx = NULL;
        return LM_ERR_HW;
    }

    i2s_std_config_t std_config = {
        .clk_cfg = I2S_STD_CLK_DEFAULT_CONFIG(LM_AUDIO_SAMPLE_RATE_HZ),
        .slot_cfg = I2S_STD_PHILIPS_SLOT_DEFAULT_CONFIG(
            I2S_DATA_BIT_WIDTH_16BIT, I2S_SLOT_MODE_MONO),
        .gpio_cfg =
            {
                .mclk = I2S_GPIO_UNUSED,
                .bclk = (gpio_num_t)LM_PIN_I2S_BCLK,
                .ws = (gpio_num_t)LM_PIN_I2S_WS,
                .dout = (gpio_num_t)LM_PIN_SPK_DIN, /* to MAX98357A DIN */
                .din = (gpio_num_t)LM_PIN_MIC_SD,   /* from INMP441 SD */
                .invert_flags = {.mclk_inv = false,
                                 .bclk_inv = false,
                                 .ws_inv = false},
            },
    };
    /* TODO(bench): confirm slot mask against INMP441 L/R wiring
     * (LM_MIC_SLOT_IS_LEFT) and MAX98357A mono behaviour; Philips format
     * assumed for both parts, verify against datasheets + scope. */
    std_config.slot_cfg.slot_mask =
        LM_MIC_SLOT_IS_LEFT ? I2S_STD_SLOT_LEFT : I2S_STD_SLOT_RIGHT;

    if (i2s_channel_init_std_mode(s_tx, &std_config) != ESP_OK ||
        i2s_channel_init_std_mode(s_rx, &std_config) != ESP_OK ||
        i2s_channel_enable(s_tx) != ESP_OK ||
        i2s_channel_enable(s_rx) != ESP_OK) {
        lm_audio_bus_stop();
        return LM_ERR_HW;
    }
    return LM_OK;
#else
    return LM_ERR_NOT_SUPPORTED;
#endif
}

lm_err_t lm_audio_bus_stop(void)
{
#ifdef ESP_PLATFORM
    lm_err_t result = LM_OK;
    if (s_tx != NULL) {
        if (i2s_channel_disable(s_tx) != ESP_OK ||
            i2s_del_channel(s_tx) != ESP_OK) {
            result = LM_ERR_HW;
        }
        s_tx = NULL;
    }
    if (s_rx != NULL) {
        if (i2s_channel_disable(s_rx) != ESP_OK ||
            i2s_del_channel(s_rx) != ESP_OK) {
            result = LM_ERR_HW;
        }
        s_rx = NULL;
    }
    return result;
#else
    return LM_ERR_NOT_SUPPORTED;
#endif
}

int lm_audio_bus_is_running(void)
{
#ifdef ESP_PLATFORM
    return s_tx != NULL && s_rx != NULL;
#else
    return 0;
#endif
}

lm_err_t lm_audio_bus_read(int16_t *samples, size_t count, size_t *read_out)
{
    if (samples == NULL || read_out == NULL) {
        return LM_ERR_INVALID;
    }
    *read_out = 0;
#ifdef ESP_PLATFORM
    if (s_rx == NULL) {
        return LM_ERR_INVALID;
    }
    size_t bytes_read = 0;
    /* TODO(bench): timeout budget; caller must re-check mute mid-record. */
    esp_err_t err = i2s_channel_read(s_rx, samples, count * sizeof(int16_t),
                                     &bytes_read, 100 /* ms */);
    *read_out = bytes_read / sizeof(int16_t);
    return err == ESP_OK ? LM_OK : LM_ERR_HW;
#else
    (void)count;
    return LM_ERR_NOT_SUPPORTED;
#endif
}

lm_err_t lm_audio_bus_write(const int16_t *samples, size_t count,
                            size_t *written_out)
{
    if (samples == NULL || written_out == NULL) {
        return LM_ERR_INVALID;
    }
    *written_out = 0;
#ifdef ESP_PLATFORM
    if (s_tx == NULL) {
        return LM_ERR_INVALID;
    }
    size_t bytes_written = 0;
    esp_err_t err = i2s_channel_write(s_tx, samples, count * sizeof(int16_t),
                                      &bytes_written, 100 /* ms */);
    *written_out = bytes_written / sizeof(int16_t);
    return err == ESP_OK ? LM_OK : LM_ERR_HW;
#else
    (void)count;
    return LM_ERR_NOT_SUPPORTED;
#endif
}
