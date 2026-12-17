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
 * Wire format: Philips I2S, 32-bit stereo slots, BCLK = 64 x sample rate
 * (board_config.h explains why 16-bit slots would violate the INMP441
 * timing). This module is the conversion boundary: callers only ever see
 * signed 16-bit mono samples at LM_AUDIO_SAMPLE_RATE_HZ. RX extracts the
 * microphone's slot and discards the tri-stated one; TX duplicates mono
 * into both slots so the amp's unverified SD_MODE channel select cannot
 * halve or drop the signal.
 *
 * The bus is started on demand for a recording/playback session and stopped
 * after; clocks do not run while idle (deliberate capture only, and no
 * clocked-but-idle microphone). Version 1 flows are half-duplex (record
 * question, then play answer) even though the peripheral is full duplex:
 * mic.c/speaker.c each stop the shared bus, so overlapping record+play
 * needs reference counting first. TODO(bench): verify INMP441 slot (L/R
 * wiring), MAX98357A gain/SD_MODE wiring, pop noise on start/stop, DMA
 * depth vs underrun, and whether simultaneous record+play is ever needed.
 * Design: docs/audio-pipeline.md.
 */

lm_err_t lm_audio_bus_start(void); /* LM_ERR_NOT_SUPPORTED on host */
lm_err_t lm_audio_bus_stop(void);
int lm_audio_bus_is_running(void);

/* Blocking transfers, valid only while the bus is running. Samples are
 * signed 16-bit mono at LM_AUDIO_SAMPLE_RATE_HZ. A transfer may complete
 * partially (timeout): *_out always reports what actually moved, and the
 * caller owns framing (accumulate to whole LM_AUDIO_FRAME_SAMPLES frames
 * before the ring/codec; see audio_frame.h). The caller must also poll
 * mute between reads: a muted microphone returns silence, not an error,
 * and the session must still be aborted and discarded. */
lm_err_t lm_audio_bus_read(int16_t *samples, size_t count, size_t *read_out);
lm_err_t lm_audio_bus_write(const int16_t *samples, size_t count,
                            size_t *written_out);

#endif /* LM_AUDIO_BUS_H */
