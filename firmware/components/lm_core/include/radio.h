#ifndef LM_RADIO_H
#define LM_RADIO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lm_ble_frag.h"
#include "lm_err.h"

/*
 * Phone link: BLE peripheral (NimBLE) carrying opaque protocol frames
 * over the GATT profile in docs/ble-gatt.md (one service, write +
 * notify characteristics, fragment layer in lm_ble_frag.h).
 *
 * Layering: this module owns the BLE link (advertising, bonding,
 * encryption, MTU, fragmentation). It does NOT own protocol identity,
 * auth, or session state: frames handed to lm_radio_send_frame must
 * already be encoded (and, for session traffic, sealed) by the protocol
 * layer, and frames delivered to the receive callback are unvalidated
 * wire data until the protocol layer accepts them. BLE bonding is
 * defence in depth only; capture/media/speech additionally require the
 * protocol session (sealed session_ready), which is why
 * lm_radio_is_connected reports the protocol session, not the BLE link.
 *
 * Status: structure only. The NimBLE path is compile-guarded behind
 * ESP_PLATFORM, has not been compiled with ESP-IDF in this slice, and
 * has never run on hardware. On host every entry point fails closed.
 *
 * TODO(bench): negotiated MTU/PHY/connection interval with the owner's
 * iPhone; BLE vs Wi-Fi burst time/power for a photo and a 60 s video;
 * advertising interval vs reconnect latency and idle current.
 * Identity-key storage boundary: lm_identity_store.h +
 * docs/identity-key-storage.md (NVS encryption provisioning and the
 * factory-reset gesture are still open there).
 * TODO(security): pairing window gesture/confirmation UX, auth rate
 * limiting (docs/ble-gatt.md).
 */

typedef enum {
    /* BLE link up, encrypted and bonded. NOT a protocol session: no
     * capture/media/speech until the protocol layer reports
     * session_ready via lm_radio_set_session_ready. */
    LM_RADIO_EVENT_LINK_ENCRYPTED = 0,
    /* Link down for any reason. Session keys, partial frames, and
     * unsaved media must be discarded by the caller immediately. */
    LM_RADIO_EVENT_LINK_DOWN,
    /* Negotiated ATT MTU changed (value in lm_radio_att_mtu). */
    LM_RADIO_EVENT_MTU_CHANGED,
    /* Fragment-layer violation/gap from the peer. Fail closed: the
     * caller ends the session and disconnects; never resynchronise. */
    LM_RADIO_EVENT_TRANSPORT_ERROR
} lm_radio_event_t;

typedef struct {
    /* Called from the NimBLE host task context: must not block. Copy
     * anything needed before returning. */
    void (*on_event)(lm_radio_event_t event, void *ctx);
    /* One complete reassembled protocol frame (unvalidated wire data).
     * frame is valid only for the duration of the call. */
    void (*on_frame)(lm_ble_channel_t channel, const uint8_t *frame,
                     size_t len, void *ctx);
    void *ctx;
} lm_radio_callbacks_t;

/* Register callbacks before lm_radio_init. NULL clears them. */
void lm_radio_set_callbacks(const lm_radio_callbacks_t *callbacks);

/* Initialise the NimBLE peripheral (GATT service, bonding, advertising
 * policy). Precondition: app_main already called nvs_flash_init()
 * (single NVS owner). Does not by itself accept data: the link must
 * encrypt and bond, then the protocol session must auth. */
lm_err_t lm_radio_init(void);

/* Advertising modes: pairing mode is time-boxed and single-attempt
 * (docs/ble-gatt.md); bonded mode is the slow idle advertisement a
 * paired phone reconnects to. OFF stops advertising (e.g. connected). */
typedef enum {
    LM_RADIO_ADV_OFF = 0,
    LM_RADIO_ADV_BONDED_IDLE,
    LM_RADIO_ADV_PAIRING_WINDOW
} lm_radio_adv_mode_t;

lm_err_t lm_radio_set_advertising(lm_radio_adv_mode_t mode);

/* BLE link state (not protocol session state). */
bool lm_radio_link_encrypted(void);
uint16_t lm_radio_att_mtu(void); /* 0 when no link */

/* Protocol session state, owned by the protocol layer. The state
 * machine's CONNECT event must wait for this, not for link encryption. */
void lm_radio_set_session_ready(bool ready);
bool lm_radio_is_connected(void); /* session_ready, not just BLE link */

/* Send one encoded protocol frame on a channel. Fragments to the
 * negotiated MTU. Control frames are the caller's priority: the caller
 * must not queue bulk ahead of pending control (docs/ble-gatt.md);
 * a proper priority TX queue is TODO(bench) in radio.c. Fails closed
 * with LM_ERR_DISCONNECTED unless link is encrypted, bonded, and the
 * phone subscribed to notifications. */
lm_err_t lm_radio_send_frame(lm_ble_channel_t channel, const uint8_t *frame,
                             size_t len);

/* Disconnect the current central (session teardown, auth failure). */
lm_err_t lm_radio_disconnect(void);

/* Forget all BLE bonds. The paired protocol identity must be deleted by
 * the protocol layer at the same time; either alone is not an unpair. */
lm_err_t lm_radio_forget_bonds(void);

/* Legacy pre-protocol entry points, kept so app_main.c links unchanged.
 * They fail closed: frames are encoded by the protocol layer and sent
 * with lm_radio_send_frame. TODO(protocol): remove when app_main is
 * rewired to the protocol layer. */
lm_err_t lm_radio_send_control(uint16_t msg_type, const uint8_t *payload,
                               size_t len);
lm_err_t lm_radio_send_media_chunk(const uint8_t *data, size_t len);

#endif /* LM_RADIO_H */
