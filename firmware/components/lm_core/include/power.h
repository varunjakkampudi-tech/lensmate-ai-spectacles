#ifndef LM_POWER_H
#define LM_POWER_H

#include <stdbool.h>
#include <stdint.h>

#include "lm_err.h"
#include "state_machine.h" /* lm_battery_level_t */

/*
 * Battery level classification: pure logic, host-testable.
 *
 * Thresholds are PLACEHOLDERS for a single-cell Li-Po under load and must be
 * calibrated on the bench against the real cell, divider, and current draw
 * before any battery-life or shutdown claim. TODO(bench): the BOM pin plan
 * has no battery-sense ADC pin or divider yet, so lm_power_read_mv() has no
 * hardware path; allocating one (D7 spare is a candidate) is a bench task.
 *
 * Hysteresis: worsening is immediate at the threshold; improving requires
 * clearing the threshold by LM_BATTERY_HYSTERESIS_MV, so a load sag does
 * not flap the level.
 */

#define LM_BATTERY_LOW_MV 3550u      /* TODO(bench): calibrate */
#define LM_BATTERY_CRITICAL_MV 3400u /* TODO(bench): calibrate */
#define LM_BATTERY_HYSTERESIS_MV 50u
#define LM_BATTERY_FULL_MV 4200u
#define LM_BATTERY_EMPTY_MV 3300u

/* Stateless classification of one reading. */
lm_battery_level_t lm_battery_level_from_mv(uint32_t millivolts);

/* Stateful classifier with hysteresis. Returns true if the level changed,
 * in which case the caller should feed the matching SM battery event. */
typedef struct {
    lm_battery_level_t level;
} lm_battery_classifier_t;

void lm_battery_classifier_init(lm_battery_classifier_t *classifier);
bool lm_battery_classifier_update(lm_battery_classifier_t *classifier,
                                  uint32_t millivolts);

/* Crude 0-100 estimate, linear between empty/full. Uncalibrated placeholder
 * for UI/reporting only; never use it for safety decisions. */
uint8_t lm_battery_percent_estimate(uint32_t millivolts);

/* Hardware side. No sense pin/divider in the current pin plan, so this
 * returns LM_ERR_NOT_SUPPORTED everywhere until the bench design adds one.
 * TODO(bench): add divider + ADC channel, calibrate, then implement. */
lm_err_t lm_power_read_mv(uint32_t *millivolts_out);

/* Overheat is a placeholder input: no temperature sensor is in the BOM.
 * TODO(bench): decide sensor (ESP32-S3 internal sensor is die temperature,
 * not skin/frame temperature) and threshold from measured frame heat.
 * Until then this always reports false and the SM overheat path is only
 * exercised by host tests and explicit caller events. */
bool lm_power_overheated(void);

#endif /* LM_POWER_H */
