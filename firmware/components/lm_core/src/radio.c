#include "radio.h"

#include <string.h>

/*
 * BLE peripheral (NimBLE) implementing the GATT profile in
 * docs/ble-gatt.md, plus fail-closed host stubs.
 *
 * Honest status: the ESP_PLATFORM path below is structure written
 * against the ESP-IDF 5.x NimBLE API. It has not been compiled with
 * ESP-IDF in this slice and has never run on hardware; the first
 * idf.py build and bench pairing run are what prove it. Protocol
 * identity/auth/session crypto live above this module: the radio
 * moves opaque frames and must never be described as an authenticated
 * session by itself.
 */

static lm_radio_callbacks_t s_callbacks;
static bool s_session_ready = false;

void lm_radio_set_callbacks(const lm_radio_callbacks_t *callbacks)
{
    if (callbacks == NULL) {
        memset(&s_callbacks, 0, sizeof(s_callbacks));
    } else {
        s_callbacks = *callbacks;
    }
}

void lm_radio_set_session_ready(bool ready)
{
    s_session_ready = ready;
}

bool lm_radio_is_connected(void)
{
    /* Session, not link: encrypted BLE without protocol auth is not
     * "connected" for capture purposes. */
    return s_session_ready && lm_radio_link_encrypted();
}

lm_err_t lm_radio_send_control(uint16_t msg_type, const uint8_t *payload,
                               size_t len)
{
    (void)msg_type;
    (void)payload;
    (void)len;
    return LM_ERR_NOT_SUPPORTED; /* protocol layer encodes + send_frame */
}

lm_err_t lm_radio_send_media_chunk(const uint8_t *data, size_t len)
{
    (void)data;
    (void)len;
    return LM_ERR_NOT_SUPPORTED;
}

#ifndef ESP_PLATFORM

/* Host: no radio. Everything fails closed; host tests pin this. */
lm_err_t lm_radio_init(void) { return LM_ERR_NOT_SUPPORTED; }
lm_err_t lm_radio_set_advertising(lm_radio_adv_mode_t mode)
{
    (void)mode;
    return LM_ERR_NOT_SUPPORTED;
}
bool lm_radio_link_encrypted(void) { return false; }
uint16_t lm_radio_att_mtu(void) { return 0; }
lm_err_t lm_radio_send_frame(lm_ble_channel_t channel, const uint8_t *frame,
                             size_t len)
{
    (void)channel;
    (void)frame;
    (void)len;
    return LM_ERR_NOT_SUPPORTED;
}
lm_err_t lm_radio_disconnect(void) { return LM_ERR_NOT_SUPPORTED; }
lm_err_t lm_radio_forget_bonds(void) { return LM_ERR_NOT_SUPPORTED; }

#else /* ESP_PLATFORM */

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "host/ble_att.h"
#include "host/ble_gap.h"
#include "host/ble_gatt.h"
#include "host/ble_hs.h"
#include "host/ble_sm.h"
#include "host/ble_store.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

/* ESP-IDF provides ble_store_config_init() without a public header
 * declaration; declare it here (same pattern as ESP-IDF examples). */
void ble_store_config_init(void);

static const char *TAG = "lm_radio";

/* One connection, one reassembly buffer per channel. Static, no heap:
 * 2 x 16 KiB. TODO(bench): confirm BSS budget against camera/audio
 * buffers; control frames are far smaller than the max frame and the
 * control buffer could shrink once the protocol layer caps them. */
static uint8_t s_rx_control_buf[LM_PROTOCOL_MAX_FRAME_BYTES];
static uint8_t s_rx_bulk_buf[LM_PROTOCOL_MAX_FRAME_BYTES];
static lm_ble_rx_t s_rx_control;
static lm_ble_rx_t s_rx_bulk;

static uint16_t s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
static bool s_link_encrypted = false;
static bool s_notify_subscribed = false;
static uint16_t s_att_mtu = 0;
static uint16_t s_tx_frame_id = 0;
static lm_radio_adv_mode_t s_adv_mode = LM_RADIO_ADV_BONDED_IDLE;
static uint8_t s_own_addr_type = 0;
static bool s_host_synced = false;
static SemaphoreHandle_t s_tx_mutex = NULL;
static uint16_t s_glasses_to_phone_handle = 0;

static void emit_event(lm_radio_event_t event)
{
    if (s_callbacks.on_event != NULL) {
        s_callbacks.on_event(event, s_callbacks.ctx);
    }
}

static int gap_event_cb(struct ble_gap_event *event, void *arg);
static int start_advertising(void);

/* True if this peer identity already has a stored bond. Used to refuse
 * new bonding outside the pairing window: Just Works bonding with a
 * stranger who connects during idle advertising must never succeed.
 * TODO(bench): verify peer_id_addr is the resolved identity address at
 * connect time for RPA peers, and this store query's semantics. */
static bool peer_is_bonded(const ble_addr_t *peer_id_addr)
{
    struct ble_store_key_sec key;
    struct ble_store_value_sec value;
    memset(&key, 0, sizeof(key));
    key.peer_addr = *peer_id_addr;
    return ble_store_read_peer_sec(&key, &value) == 0;
}

static void link_down(void)
{
    s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    s_link_encrypted = false;
    s_notify_subscribed = false;
    s_att_mtu = 0;
    s_session_ready = false;
    lm_ble_rx_reset(&s_rx_control);
    lm_ble_rx_reset(&s_rx_bulk);
    emit_event(LM_RADIO_EVENT_LINK_DOWN);
}

/* phone_to_glasses write: one fragment. Reassemble per channel and hand
 * complete frames up. Access requires an encrypted, bonded link; the
 * WRITE_ENC flag makes the stack check first, this is the second net. */
static int phone_to_glasses_access(uint16_t conn_handle, uint16_t attr_handle,
                                   struct ble_gatt_access_ctxt *ctxt,
                                   void *arg)
{
    (void)attr_handle;
    (void)arg;
    if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR) {
        return BLE_ATT_ERR_REQ_NOT_SUPPORTED;
    }
    if (conn_handle != s_conn_handle || !s_link_encrypted) {
        return BLE_ATT_ERR_INSUFFICIENT_ENC;
    }
    uint16_t att_len = OS_MBUF_PKTLEN(ctxt->om);
    if (att_len <= LM_BLE_FRAG_HEADER_BYTES ||
        att_len > s_att_mtu - 3u) {
        /* Oversize or empty fragment: violation, never truncate. */
        emit_event(LM_RADIO_EVENT_TRANSPORT_ERROR);
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    /* Bounded by MTU (<= 517), so a stack buffer is safe. */
    uint8_t att_value[BLE_ATT_MTU_MAX];
    uint16_t copied = 0;
    if (ble_hs_mbuf_to_flat(ctxt->om, att_value, att_len, &copied) != 0 ||
        copied != att_len) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    uint8_t channel = (uint8_t)((att_value[0] >> 4) & 0x03u);
    lm_ble_rx_t *rx = NULL;
    if (channel == LM_BLE_CHANNEL_CONTROL) {
        rx = &s_rx_control;
    } else if (channel == LM_BLE_CHANNEL_BULK) {
        rx = &s_rx_bulk;
    } else {
        emit_event(LM_RADIO_EVENT_TRANSPORT_ERROR);
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    size_t frame_len = 0;
    lm_ble_rx_status_t status =
        lm_ble_rx_feed(rx, att_value, att_len, &frame_len);
    if (status == LM_BLE_RX_ERROR) {
        /* Gap/violation on a reliable ordered link: fail closed. The
         * caller ends the session and disconnects; no resync. */
        ESP_LOGW(TAG, "fragment error on channel %u", channel);
        emit_event(LM_RADIO_EVENT_TRANSPORT_ERROR);
        return BLE_ATT_ERR_UNLIKELY;
    }
    if (status == LM_BLE_RX_COMPLETE && s_callbacks.on_frame != NULL) {
        s_callbacks.on_frame((lm_ble_channel_t)channel, rx->buffer,
                             frame_len, s_callbacks.ctx);
    }
    return 0;
}

/* glasses_to_phone is notify-only; reads are refused. */
static int glasses_to_phone_access(uint16_t conn_handle, uint16_t attr_handle,
                                   struct ble_gatt_access_ctxt *ctxt,
                                   void *arg)
{
    (void)conn_handle;
    (void)attr_handle;
    (void)ctxt;
    (void)arg;
    return BLE_ATT_ERR_READ_NOT_PERMITTED;
}

static const ble_uuid128_t s_service_uuid =
    BLE_UUID128_INIT(LM_BLE_SERVICE_UUID_NIMBLE_BYTES);
static const ble_uuid128_t s_phone_to_glasses_uuid =
    BLE_UUID128_INIT(LM_BLE_PHONE_TO_GLASSES_UUID_NIMBLE_BYTES);
static const ble_uuid128_t s_glasses_to_phone_uuid =
    BLE_UUID128_INIT(LM_BLE_GLASSES_TO_PHONE_UUID_NIMBLE_BYTES);

static const struct ble_gatt_svc_def s_gatt_services[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_service_uuid.u,
        .characteristics =
            (struct ble_gatt_chr_def[]){
                {
                    .uuid = &s_phone_to_glasses_uuid.u,
                    .access_cb = phone_to_glasses_access,
                    .flags = BLE_GATT_CHR_F_WRITE |
                             BLE_GATT_CHR_F_WRITE_NO_RSP |
                             BLE_GATT_CHR_F_WRITE_ENC,
                    .min_key_size = 16,
                },
                {
                    .uuid = &s_glasses_to_phone_uuid.u,
                    .access_cb = glasses_to_phone_access,
                    .flags = BLE_GATT_CHR_F_NOTIFY,
                    .min_key_size = 16,
                    .val_handle = &s_glasses_to_phone_handle,
                },
                {0},
            },
    },
    {0},
};

static int start_advertising(void)
{
    if (!s_host_synced || s_adv_mode == LM_RADIO_ADV_OFF ||
        s_conn_handle != BLE_HS_CONN_HANDLE_NONE) {
        return 0;
    }
    /* Privacy (docs/ble-gatt.md): flags + service UUID only. No name,
     * no manufacturer data, no state, empty scan response. Address
     * privacy (RPA rotation) is a stack configuration item:
     * TODO(bench): verify NimBLE host privacy on ESP-IDF and iOS
     * reconnection across rotations before claiming it. */
    struct ble_hs_adv_fields fields;
    memset(&fields, 0, sizeof(fields));
    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    fields.uuids128 = &s_service_uuid;
    fields.num_uuids128 = 1;
    fields.uuids128_is_complete = 1;
    int rc = ble_gap_adv_set_fields(&fields);
    if (rc != 0) {
        ESP_LOGE(TAG, "adv set fields failed: %d", rc);
        return rc;
    }
    struct ble_gap_adv_params params;
    memset(&params, 0, sizeof(params));
    params.conn_mode = BLE_GAP_CONN_MODE_UND;
    params.disc_mode = BLE_GAP_DISC_MODE_GEN;
    /* Intervals in 0.625 ms units. Fast only in the pairing window;
     * slow idle advertising saves power and tracking surface.
     * TODO(bench): tune from reconnect latency + idle current. */
    if (s_adv_mode == LM_RADIO_ADV_PAIRING_WINDOW) {
        params.itvl_min = 160; /* 100 ms */
        params.itvl_max = 240; /* 150 ms */
    } else {
        params.itvl_min = 1600; /* 1 s */
        params.itvl_max = 1600;
    }
    /* TODO(bench): directed advertising to the bonded phone for idle
     * mode, if NimBLE + iOS cooperate with resolvable addresses. */
    rc = ble_gap_adv_start(s_own_addr_type, NULL, BLE_HS_FOREVER, &params,
                           gap_event_cb, NULL);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        ESP_LOGE(TAG, "adv start failed: %d", rc);
    }
    return rc;
}

static int gap_event_cb(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT: {
        if (event->connect.status != 0) {
            start_advertising();
            return 0;
        }
        struct ble_gap_conn_desc desc;
        if (ble_gap_conn_find(event->connect.conn_handle, &desc) != 0) {
            ble_gap_terminate(event->connect.conn_handle,
                              BLE_ERR_REM_USER_CONN_TERM);
            return 0;
        }
        bool bonded = peer_is_bonded(&desc.peer_id_addr);
        if (!bonded && s_adv_mode != LM_RADIO_ADV_PAIRING_WINDOW) {
            /* Stranger outside the pairing window: no bonding, no data. */
            ESP_LOGW(TAG, "refusing unbonded central outside pairing");
            ble_gap_terminate(event->connect.conn_handle,
                              BLE_ERR_REM_USER_CONN_TERM);
            return 0;
        }
        s_conn_handle = event->connect.conn_handle;
        s_att_mtu = ble_att_mtu(s_conn_handle);
        /* Encrypt (bonded: LTK; pairing window: Just Works LESC) before
         * any characteristic data moves. */
        int rc = ble_gap_security_initiate(s_conn_handle);
        if (rc != 0) {
            ESP_LOGW(TAG, "security initiate failed: %d", rc);
            ble_gap_terminate(s_conn_handle, BLE_ERR_REM_USER_CONN_TERM);
        }
        return 0;
    }
    case BLE_GAP_EVENT_DISCONNECT: {
        bool was_pairing = s_adv_mode == LM_RADIO_ADV_PAIRING_WINDOW;
        link_down();
        if (was_pairing) {
            /* Pairing window is single-attempt: caller re-arms it
             * explicitly. TODO(bench): also enforce window expiry in
             * the radio (timer) once the pairing gesture exists. */
            s_adv_mode = LM_RADIO_ADV_OFF;
        }
        start_advertising();
        return 0;
    }
    case BLE_GAP_EVENT_ENC_CHANGE: {
        struct ble_gap_conn_desc desc;
        if (event->enc_change.status != 0 ||
            ble_gap_conn_find(event->enc_change.conn_handle, &desc) != 0 ||
            !desc.sec_state.encrypted || !desc.sec_state.bonded) {
            ESP_LOGW(TAG, "encryption/bonding failed: %d",
                     event->enc_change.status);
            ble_gap_terminate(event->enc_change.conn_handle,
                              BLE_ERR_REM_USER_CONN_TERM);
            return 0;
        }
        s_link_encrypted = true;
        /* Bonding is not protocol auth: the caller now runs hello +
         * mutual auth and only then sets session_ready. */
        emit_event(LM_RADIO_EVENT_LINK_ENCRYPTED);
        return 0;
    }
    case BLE_GAP_EVENT_MTU:
        if (event->mtu.conn_handle == s_conn_handle) {
            s_att_mtu = event->mtu.value;
            emit_event(LM_RADIO_EVENT_MTU_CHANGED);
        }
        return 0;
    case BLE_GAP_EVENT_SUBSCRIBE:
        if (event->subscribe.conn_handle == s_conn_handle &&
            event->subscribe.attr_handle == s_glasses_to_phone_handle) {
            s_notify_subscribed = event->subscribe.cur_notify != 0;
        }
        return 0;
    case BLE_GAP_EVENT_REPEAT_PAIRING: {
        /* Peer lost its bond and wants to re-pair: delete the stale
         * bond and retry. Protocol identity must also be re-confirmed
         * by the owner; this only clears the BLE layer.
         * TODO(security): only allow this inside the pairing window. */
        struct ble_gap_conn_desc desc;
        if (ble_gap_conn_find(event->repeat_pairing.conn_handle, &desc) ==
            0) {
            ble_store_util_delete_peer(&desc.peer_id_addr);
        }
        return BLE_GAP_REPEAT_PAIRING_RETRY;
    }
    case BLE_GAP_EVENT_PASSKEY_ACTION: {
        /* No display/keyboard: IO capability is NoInputNoOutput, so
         * pairing is Just Works and no passkey action is expected.
         * Anything else is refused, never auto-confirmed: owner
         * confirmation happens at the protocol layer
         * (docs/ble-gatt.md). */
        struct ble_sm_io pkey;
        memset(&pkey, 0, sizeof(pkey));
        pkey.action = event->passkey.params.action;
        if (pkey.action == BLE_SM_IOACT_NUMCMP) {
            pkey.numcmp_accept = 0;
            ble_sm_inject_io(event->passkey.conn_handle, &pkey);
        }
        return 0;
    }
    case BLE_GAP_EVENT_NOTIFY_TX:
        /* TODO(bench): TX queue wakeup point. The current send path
         * retries on BLE_HS_ENOMEM; a priority queue (control preempts
         * bulk between fragments) replaces that. */
        return 0;
    default:
        return 0;
    }
}

static void on_host_reset(int reason)
{
    ESP_LOGW(TAG, "NimBLE host reset: %d", reason);
    s_host_synced = false;
    link_down();
}

static void on_host_sync(void)
{
    int rc = ble_hs_util_ensure_addr(0);
    if (rc != 0) {
        ESP_LOGE(TAG, "ensure addr failed: %d", rc);
        return;
    }
    rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
    if (rc != 0) {
        ESP_LOGE(TAG, "infer addr type failed: %d", rc);
        return;
    }
    s_host_synced = true;
    start_advertising();
}

static void host_task(void *param)
{
    (void)param;
    nimble_port_run(); /* returns only on nimble_port_stop */
    nimble_port_deinit();
    vTaskDelete(NULL);
}

lm_err_t lm_radio_init(void)
{
    /* Precondition: app_main already called nvs_flash_init() (single
     * NVS owner; identity store and NimBLE bonds share the default NVS
     * partition). NVS is never erased silently here: a full or
     * version-mismatched NVS is a bench/recovery decision, not
     * something firmware does to a paired device on boot. Factory
     * reset (lm_identity_store.h) is the only erase path. */
    esp_err_t err = ESP_OK;
    if (!lm_ble_rx_init(&s_rx_control, LM_BLE_CHANNEL_CONTROL,
                        s_rx_control_buf, sizeof(s_rx_control_buf)) ||
        !lm_ble_rx_init(&s_rx_bulk, LM_BLE_CHANNEL_BULK, s_rx_bulk_buf,
                        sizeof(s_rx_bulk_buf))) {
        return LM_ERR_HW;
    }
    if (s_tx_mutex == NULL) {
        s_tx_mutex = xSemaphoreCreateMutex();
        if (s_tx_mutex == NULL) {
            return LM_ERR_HW;
        }
    }

    err = nimble_port_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nimble init failed: %d", (int)err);
        return LM_ERR_HW;
    }
    ble_hs_cfg.reset_cb = on_host_reset;
    ble_hs_cfg.sync_cb = on_host_sync;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    /* LESC bonding, NoInputNoOutput (no display/keyboard -> Just
     * Works; MITM resistance is the protocol layer's owner
     * confirmation, not BLE's). Distribute LTK + IRK both ways so
     * reconnection and address resolution work. */
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_NO_IO;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 0;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_our_key_dist =
        BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist =
        BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;

    ble_att_set_preferred_mtu(LM_BLE_ATT_PREFERRED_MTU);
    ble_svc_gap_init();
    ble_svc_gatt_init();
    /* Generic product name only; never advertised, readable after
     * connect via GAP. No owner or device-unique data. */
    ble_svc_gap_device_name_set("LensMate Glasses");

    int rc = ble_gatts_count_cfg(s_gatt_services);
    if (rc == 0) {
        rc = ble_gatts_add_svcs(s_gatt_services);
    }
    if (rc != 0) {
        ESP_LOGE(TAG, "gatt service registration failed: %d", rc);
        return LM_ERR_HW;
    }
    ble_store_config_init();
    nimble_port_freertos_init(host_task);
    return LM_OK;
}

lm_err_t lm_radio_set_advertising(lm_radio_adv_mode_t mode)
{
    s_adv_mode = mode;
    if (mode == LM_RADIO_ADV_OFF) {
        ble_gap_adv_stop();
        return LM_OK;
    }
    /* Restart so interval/mode changes take effect. */
    ble_gap_adv_stop();
    return start_advertising() == 0 ? LM_OK : LM_ERR_HW;
}

bool lm_radio_link_encrypted(void)
{
    return s_link_encrypted &&
           s_conn_handle != BLE_HS_CONN_HANDLE_NONE;
}

uint16_t lm_radio_att_mtu(void)
{
    return lm_radio_link_encrypted() ? s_att_mtu : 0;
}

lm_err_t lm_radio_send_frame(lm_ble_channel_t channel, const uint8_t *frame,
                             size_t len)
{
    if (frame == NULL || len == 0) {
        return LM_ERR_INVALID;
    }
    if (!lm_radio_link_encrypted() || !s_notify_subscribed) {
        return LM_ERR_DISCONNECTED; /* fail closed, never queue plaintext */
    }
    if (xSemaphoreTake(s_tx_mutex, pdMS_TO_TICKS(1000)) != pdTRUE) {
        return LM_ERR_HW;
    }
    lm_ble_frag_plan_t plan;
    lm_err_t result = LM_OK;
    if (!lm_ble_frag_plan_init(&plan, channel, s_tx_frame_id, len,
                               s_att_mtu)) {
        result = LM_ERR_INVALID;
    } else {
        s_tx_frame_id++;
        /* TODO(bench): priority TX queue so a control frame queued
         * mid-bulk-frame interleaves between bulk fragments. Today the
         * mutex serialises whole frames: correct, but a bulk frame
         * delays control by its full fragment train. The fragment
         * format already permits the interleave. */
        for (size_t i = 0; i < plan.fragment_count && result == LM_OK;
             i++) {
            uint8_t att_value[BLE_ATT_MTU_MAX];
            size_t offset = 0;
            size_t slice_len = 0;
            if (!lm_ble_frag_plan_get(&plan, i, att_value, &offset,
                                      &slice_len)) {
                result = LM_ERR_INVALID;
                break;
            }
            memcpy(att_value + LM_BLE_FRAG_HEADER_BYTES, frame + offset,
                   slice_len);
            uint16_t att_len =
                (uint16_t)(LM_BLE_FRAG_HEADER_BYTES + slice_len);
            /* Bounded retry on mbuf exhaustion: dropping a fragment
             * silently would corrupt the frame; failing the send lets
             * the caller tear the session down instead.
             * TODO(bench): replace polling with NOTIFY_TX wakeup and
             * measure the right bound. */
            int rc = BLE_HS_ENOMEM;
            for (int attempt = 0; attempt < 100 && rc == BLE_HS_ENOMEM;
                 attempt++) {
                struct os_mbuf *om =
                    ble_hs_mbuf_from_flat(att_value, att_len);
                if (om == NULL) {
                    rc = BLE_HS_ENOMEM;
                } else {
                    rc = ble_gatts_notify_custom(
                        s_conn_handle, s_glasses_to_phone_handle, om);
                }
                if (rc == BLE_HS_ENOMEM) {
                    vTaskDelay(pdMS_TO_TICKS(10));
                }
            }
            if (rc != 0) {
                ESP_LOGW(TAG, "notify failed: %d", rc);
                result = LM_ERR_HW;
            }
        }
    }
    xSemaphoreGive(s_tx_mutex);
    return result;
}

lm_err_t lm_radio_disconnect(void)
{
    if (s_conn_handle == BLE_HS_CONN_HANDLE_NONE) {
        return LM_OK;
    }
    s_session_ready = false;
    int rc = ble_gap_terminate(s_conn_handle, BLE_ERR_REM_USER_CONN_TERM);
    return rc == 0 ? LM_OK : LM_ERR_HW;
}

lm_err_t lm_radio_forget_bonds(void)
{
    lm_radio_disconnect();
    /* BLE bonds only. The protocol layer must delete the paired phone
     * identity at the same time (docs/ble-gatt.md). */
    int rc = ble_store_clear();
    return rc == 0 ? LM_OK : LM_ERR_HW;
}

#endif /* ESP_PLATFORM */
