#ifndef LM_RADIO_H
#define LM_RADIO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lm_err.h"

/*
 * Phone link abstraction: BLE (NimBLE) for control/state and small audio,
 * Wi-Fi burst for photo/video transfer. This skeleton only initialises the
 * stacks on ESP-IDF; pairing, authenticated sessions, replay protection,
 * and frame encoding are NOT implemented and must be built against the
 * reconciled protocol/ definition before any real data moves. Send
 * functions fail closed with LM_ERR_NOT_SUPPORTED until then: no fake
 * "connected" state, no unauthenticated capture path.
 *
 * TODO(bench): measure BLE vs Wi-Fi transfer time/power for a photo and a
 * 60 s video; decide whether Wi-Fi burst earns its complexity in v1.
 * TODO(security): bonding + authenticated session + replay counters per
 * protocol/; provider credentials never reach the glasses.
 */

lm_err_t lm_radio_init(void); /* stack init only; not a connection */
bool lm_radio_is_connected(void); /* false until auth session exists */

lm_err_t lm_radio_send_control(uint16_t msg_type, const uint8_t *payload,
                               size_t len);
lm_err_t lm_radio_send_media_chunk(const uint8_t *data, size_t len);

#endif /* LM_RADIO_H */
