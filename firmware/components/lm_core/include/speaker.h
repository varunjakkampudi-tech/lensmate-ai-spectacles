#ifndef LM_SPEAKER_H
#define LM_SPEAKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lm_err.h"

/*
 * MAX98357A amplifier + glasses speaker: the only private answer route.
 * Playback must stop on disconnect/cancel (state machine enforces); there
 * is no fallback to any other speaker in firmware. Volume is capped in
 * software. TODO(bench): measure SPL/leakage at the ear, set a safe cap
 * from measurements, check amp pop and idle current (no SD_MODE control
 * pin in the current pin plan).
 *
 * Boundary: this module owns start/stop/gain-cap only. The playback ring,
 * prebuffer, codec and transport live above it (audio_frame.h,
 * docs/audio-pipeline.md); slot duplication lives below it (audio_bus).
 * There is no other output device in firmware: stopping here is the
 * whole fail-closed story on the glasses side, and the phone must never
 * reroute answer speech to its own speaker (docs/audio-pipeline.md).
 */

#define LM_SPEAKER_MAX_GAIN_PERCENT 70u /* TODO(bench): set from SPL data */

lm_err_t lm_speaker_start(void);
lm_err_t lm_speaker_stop(void);
lm_err_t lm_speaker_write(const int16_t *samples, size_t count,
                          size_t *written_out);
bool lm_speaker_is_playing(void);

/* Pure gain application with cap + clipping; host-testable. gain_percent
 * above LM_SPEAKER_MAX_GAIN_PERCENT is clamped to the cap. */
void lm_speaker_apply_gain(int16_t *samples, size_t count,
                           unsigned gain_percent);

#endif /* LM_SPEAKER_H */
