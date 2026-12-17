#ifndef LM_AUDIO_BUS_H
#define LM_AUDIO_BUS_H

#include <stddef.h>
#include <stdint.h>

#include "lm_err.h"

/*
 * Shared I2S bus. INMP441 (RX) and MAX98357A (TX) share BCLK/WS, so both
 * directions run on ONE ESP32-S3 I2S peripheral in full duplex. Using two
 * peripherals would make both drive the shared clock pins.
 *
 * The bus is started on demand for a recording/playback session and stopped
 * after; clocks do not run while idle. TODO(bench): verify INMP441 slot
 * (L/R wiring), MAX98357A gain/SD_MODE wiring, pop noise on start/stop,
 * and whether simultaneous record+play is ever needed (Version 1 flows
 * are half-duplex: record question, then play answer).
 */

lm_err_t lm_audio_bus_start(void); /* LM_ERR_NOT_SUPPORTED on host */
lm_err_t lm_audio_bus_stop(void);
int lm_audio_bus_is_running(void);

/* Blocking transfers, valid only while the bus is running.
 * Samples are signed 16-bit mono at LM_AUDIO_SAMPLE_RATE_HZ. */
lm_err_t lm_audio_bus_read(int16_t *samples, size_t count, size_t *read_out);
lm_err_t lm_audio_bus_write(const int16_t *samples, size_t count,
                            size_t *written_out);

#endif /* LM_AUDIO_BUS_H */
