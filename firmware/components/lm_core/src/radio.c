#include "radio.h"

#ifdef ESP_PLATFORM
#include "esp_err.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "nvs_flash.h"
/* NimBLE (host/ble_hs.h, nimble/nimble_port.h) and esp_wifi.h come in
 * with the pairing/transfer implementation; not included yet so this
 * skeleton does not pretend those paths exist. */
#endif

/*
 * Stack-init skeleton only. Pairing, authenticated sessions, replay
 * protection, GATT services, Wi-Fi provisioning/burst transfer, and frame
 * encoding against the reconciled protocol/ definition are NOT implemented.
 * Nothing here claims a connection exists.
 */

lm_err_t lm_radio_init(void)
{
#ifdef ESP_PLATFORM
    /* TODO(bench): NVS init ownership (app vs radio), NimBLE host task
     * startup, advertising, bonding, GATT service definition, Wi-Fi STA
     * provisioning without hard-coded credentials, coexistence/power.
     * Each step needs on-hardware verification; until then this function
     * initialises prerequisites and reports honestly. */
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
        err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        /* TODO(security): erasing NVS destroys bonding keys; only do this
         * in bench builds, never silently in a paired device. */
        if (nvs_flash_erase() != ESP_OK || nvs_flash_init() != ESP_OK) {
            return LM_ERR_HW;
        }
    } else if (err != ESP_OK) {
        return LM_ERR_HW;
    }
    if (esp_netif_init() != ESP_OK ||
        esp_event_loop_create_default() != ESP_OK) {
        return LM_ERR_HW;
    }
    /* NimBLE and Wi-Fi are intentionally not started yet: starting
     * advertising before pairing/auth design exists would expose an
     * unauthenticated surface. TODO: implement per protocol/. */
    return LM_ERR_NOT_SUPPORTED;
#else
    return LM_ERR_NOT_SUPPORTED;
#endif
}

bool lm_radio_is_connected(void)
{
    return false; /* no authenticated session implementation yet */
}

lm_err_t lm_radio_send_control(uint16_t msg_type, const uint8_t *payload,
                               size_t len)
{
    (void)msg_type;
    (void)payload;
    (void)len;
    return LM_ERR_NOT_SUPPORTED; /* fail closed until protocol/ reconciled */
}

lm_err_t lm_radio_send_media_chunk(const uint8_t *data, size_t len)
{
    (void)data;
    (void)len;
    return LM_ERR_NOT_SUPPORTED;
}
