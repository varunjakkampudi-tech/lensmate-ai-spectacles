#include "audio_bus.h"

#include <string.h>

#include "audio_frame.h"
#include "board_config.h"

#ifdef ESP_PLATFORM
#include "driver/i2s_std.h"
#include "esp_err.h"

/* One I2S peripheral, full duplex, shared BCLK/WS (see audio_bus.h).
 * TODO(bench): every value here is unverified on hardware: slot selection
 * (INMP441 L/R wiring), clock polarity, DMA depth vs latency/underrun,
 * MAX98357A gain/SD_MODE and pop behaviour. Compile-unverified until the
 * first ESP-IDF build runs (firmware/README.md). */
static i2s_chan_handle_t s_tx = NULL;
static i2s_chan_handle_t s_rx = NULL;

/* Conversion scratch: interleaved 32-bit stereo slots for one block.
 * Static, not stack (task stack sizes are not settled) and not shared
 * across tasks: the bus has one owner task at a time. Zeroed after every
 * block so question/answer audio does not linger here. */
#define LM_AUDIO_BUS_BLOCK_FRAMES 80u /* 5 ms at 16 kHz */
static int32_t s_slots[LM_AUDIO_BUS_BLOCK_FRAMES * 2u];

static void zero_scratch(void)
{
    volatile int32_t *p = s_slots;
    for (size_t i = 0; i < LM_AUDIO_BUS_BLOCK_FRAMES * 2u; i++) {
        p[i] = 0;
    }
}
#endif

lm_err_t lm_audio_bus_start(void)
{
#ifdef ESP_PLATFORM
    if (s_tx != NULL || s_rx != NULL) {
        return LM_OK; /* already running */
    }
    i2s_chan_config_t chan_config =
        I2S_CHANNEL_DEFAULT_CONFIG(I2S_NUM_0, I2S_ROLE_MASTER);
    /* Provisional DMA depth (board_config.h): 4 x 160 frames = 40 ms. */
    chan_config.dma_desc_num = LM_AUDIO_DMA_DESC_NUM;
    chan_config.dma_frame_num = LM_AUDIO_DMA_FRAME_NUM;
    if (i2s_new_channel(&chan_config, &s_tx, &s_rx) != ESP_OK) {
        s_tx = NULL;
        s_rx = NULL;
        return LM_ERR_HW;
    }

    /* 32-bit stereo slots: BCLK = 64 x 16 kHz = 1.024 MHz, as the INMP441
     * requires (board_config.h). Both slots move in both directions; the
     * mono conversion happens in read/write below, never by narrowing
     * the wire format. */
    i2s_std_config_t std_config = {
        .clk_cfg = I2S_STD_CLK_DEFAULT_CONFIG(LM_AUDIO_SAMPLE_RATE_HZ),
        .slot_cfg = I2S_STD_PHILIPS_SLOT_DEFAULT_CONFIG(
            I2S_DATA_BIT_WIDTH_32BIT, I2S_SLOT_MODE_STEREO),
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
    std_config.slot_cfg.slot_mask = I2S_STD_SLOT_BOTH;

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
    /* Disable first, delete second: on an abort (mute/disconnect/cancel)
     * silencing the speaker and stopping the clocks outrank pop noise.
     * A graceful end-of-answer should queue silence before calling this;
     * TODO(bench): measure pop on both paths. */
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
    zero_scratch();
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
    while (*read_out < count) {
        size_t want = count - *read_out;
        if (want > LM_AUDIO_BUS_BLOCK_FRAMES) {
            want = LM_AUDIO_BUS_BLOCK_FRAMES;
        }
        size_t bytes_read = 0;
        /* TODO(bench): timeout budget; caller must re-check mute between
         * reads (a muted mic yields silence, not an error). */
        esp_err_t err = i2s_channel_read(s_rx, s_slots,
                                         want * 2u * sizeof(int32_t),
                                         &bytes_read, 100 /* ms */);
        size_t frames = bytes_read / (2u * sizeof(int32_t));
        if (frames > 0) {
            /* Extract the mic slot only; the other slot is tri-stated. */
            lm_audio_extract_slot(s_slots, frames,
                                  LM_MIC_SLOT_IS_LEFT ? 0u : 1u,
                                  samples + *read_out);
            *read_out += frames;
        }
        zero_scratch();
        if (err != ESP_OK) {
            return *read_out > 0 ? LM_OK : LM_ERR_HW;
        }
        if (frames < want) {
            break; /* short read: report partial, caller re-frames */
        }
    }
    return LM_OK;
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
    while (*written_out < count) {
        size_t want = count - *written_out;
        if (want > LM_AUDIO_BUS_BLOCK_FRAMES) {
            want = LM_AUDIO_BUS_BLOCK_FRAMES;
        }
        /* Duplicate mono into both slots (audio_frame.h: SD_MODE-proof). */
        lm_audio_duplicate_to_slots(samples + *written_out, want, s_slots);
        size_t bytes_written = 0;
        esp_err_t err = i2s_channel_write(s_tx, s_slots,
                                          want * 2u * sizeof(int32_t),
                                          &bytes_written, 100 /* ms */);
        size_t frames = bytes_written / (2u * sizeof(int32_t));
        *written_out += frames;
        zero_scratch();
        if (err != ESP_OK) {
            return *written_out > 0 ? LM_OK : LM_ERR_HW;
        }
        if (frames < want) {
            break; /* short write: caller keeps the remainder */
        }
    }
    return LM_OK;
#else
    (void)count;
    return LM_ERR_NOT_SUPPORTED;
#endif
}
