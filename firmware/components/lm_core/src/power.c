#include "power.h"

lm_battery_level_t lm_battery_level_from_mv(uint32_t millivolts)
{
    if (millivolts < LM_BATTERY_CRITICAL_MV) {
        return LM_BATTERY_CRITICAL;
    }
    if (millivolts < LM_BATTERY_LOW_MV) {
        return LM_BATTERY_LOW;
    }
    return LM_BATTERY_OK;
}

void lm_battery_classifier_init(lm_battery_classifier_t *classifier)
{
    /* Fail-closed-ish: assume LOW until a real reading proves otherwise,
     * so video is refused but ask/photo work during first measurement. */
    classifier->level = LM_BATTERY_LOW;
}

bool lm_battery_classifier_update(lm_battery_classifier_t *classifier,
                                  uint32_t millivolts)
{
    lm_battery_level_t raw = lm_battery_level_from_mv(millivolts);
    lm_battery_level_t next = classifier->level;

    if (raw > classifier->level) {
        next = raw; /* worsening is immediate */
    } else if (raw < classifier->level) {
        /* Improving requires clearing the threshold by the hysteresis. */
        uint32_t threshold = classifier->level == LM_BATTERY_CRITICAL
                                 ? LM_BATTERY_CRITICAL_MV
                                 : LM_BATTERY_LOW_MV;
        if (millivolts >= threshold + LM_BATTERY_HYSTERESIS_MV) {
            next = raw;
        }
    }

    bool changed = next != classifier->level;
    classifier->level = next;
    return changed;
}

uint8_t lm_battery_percent_estimate(uint32_t millivolts)
{
    if (millivolts <= LM_BATTERY_EMPTY_MV) {
        return 0;
    }
    if (millivolts >= LM_BATTERY_FULL_MV) {
        return 100;
    }
    uint32_t span = LM_BATTERY_FULL_MV - LM_BATTERY_EMPTY_MV;
    return (uint8_t)(((millivolts - LM_BATTERY_EMPTY_MV) * 100u) / span);
}

lm_err_t lm_power_read_mv(uint32_t *millivolts_out)
{
    (void)millivolts_out;
    /* TODO(bench): no battery-sense pin/divider in the pin plan yet.
     * Returning an invented voltage would be worse than no reading. */
    return LM_ERR_NOT_SUPPORTED;
}

bool lm_power_overheated(void)
{
    /* TODO(bench): no temperature sensor in the BOM; placeholder input. */
    return false;
}
