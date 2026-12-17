#include "lm_ble_frag.h"

#include <string.h>

/* Pure fragmentation logic per docs/ble-gatt.md. No stack, OS, or heap
 * dependency: radio.c (NimBLE) and the host tests both drive this. */

#define FRAG_FLAG_FIRST 0x02u
#define FRAG_FLAG_LAST 0x01u

static bool channel_valid(lm_ble_channel_t channel)
{
    return channel == LM_BLE_CHANNEL_CONTROL || channel == LM_BLE_CHANNEL_BULK;
}

size_t lm_ble_frag_payload_capacity(uint16_t att_mtu)
{
    /* ATT value is att_mtu - 3 (opcode + handle); header takes 8 more. */
    if (att_mtu < LM_BLE_ATT_MIN_MTU) {
        return 0;
    }
    size_t capacity = (size_t)att_mtu - 3u - LM_BLE_FRAG_HEADER_BYTES;
    return capacity; /* >= 12 at the minimum MTU, so never 0 here */
}

bool lm_ble_frag_plan_init(lm_ble_frag_plan_t *plan, lm_ble_channel_t channel,
                           uint16_t frame_id, size_t frame_len,
                           uint16_t att_mtu)
{
    if (plan == NULL || !channel_valid(channel) || frame_len == 0 ||
        frame_len > LM_PROTOCOL_MAX_FRAME_BYTES) {
        return false;
    }
    size_t capacity = lm_ble_frag_payload_capacity(att_mtu);
    if (capacity == 0) {
        return false;
    }
    plan->channel = channel;
    plan->frame_id = frame_id;
    plan->frame_len = frame_len;
    plan->payload_capacity = capacity;
    plan->fragment_count = (frame_len + capacity - 1) / capacity;
    return true;
}

bool lm_ble_frag_plan_get(const lm_ble_frag_plan_t *plan, size_t index,
                          uint8_t header_out[LM_BLE_FRAG_HEADER_BYTES],
                          size_t *offset_out, size_t *len_out)
{
    if (plan == NULL || header_out == NULL || index >= plan->fragment_count) {
        return false;
    }
    size_t offset = index * plan->payload_capacity;
    size_t remaining = plan->frame_len - offset;
    size_t len = remaining < plan->payload_capacity ? remaining
                                                    : plan->payload_capacity;
    uint8_t flags = 0;
    if (index == 0) {
        flags |= FRAG_FLAG_FIRST;
    }
    if (index == plan->fragment_count - 1) {
        flags |= FRAG_FLAG_LAST;
    }
    header_out[0] = (uint8_t)((LM_BLE_FRAG_VERSION << 6) |
                              ((uint8_t)plan->channel << 4) | flags);
    header_out[1] = 0;
    header_out[2] = (uint8_t)(plan->frame_id >> 8);
    header_out[3] = (uint8_t)plan->frame_id;
    header_out[4] = (uint8_t)(index >> 8);
    header_out[5] = (uint8_t)index;
    header_out[6] = (uint8_t)(plan->frame_len >> 8);
    header_out[7] = (uint8_t)plan->frame_len;
    if (offset_out != NULL) {
        *offset_out = offset;
    }
    if (len_out != NULL) {
        *len_out = len;
    }
    return true;
}

bool lm_ble_rx_init(lm_ble_rx_t *rx, lm_ble_channel_t channel,
                    uint8_t *buffer, size_t capacity)
{
    if (rx == NULL || !channel_valid(channel) || buffer == NULL ||
        capacity == 0 || capacity > LM_PROTOCOL_MAX_FRAME_BYTES) {
        return false;
    }
    memset(rx, 0, sizeof(*rx));
    rx->channel = channel;
    rx->buffer = buffer;
    rx->capacity = capacity;
    return true;
}

void lm_ble_rx_reset(lm_ble_rx_t *rx)
{
    if (rx == NULL) {
        return;
    }
    rx->active = false;
    rx->frame_id = 0;
    rx->total_len = 0;
    rx->received_len = 0;
    rx->next_index = 0;
    rx->fragment_len = 0;
    /* dropped_frames is a lifetime diagnostic; reset does not clear it. */
}

static lm_ble_rx_status_t rx_fail(lm_ble_rx_t *rx)
{
    if (rx->active) {
        rx->dropped_frames++;
    }
    lm_ble_rx_reset(rx);
    return LM_BLE_RX_ERROR;
}

lm_ble_rx_status_t lm_ble_rx_feed(lm_ble_rx_t *rx, const uint8_t *att_value,
                                  size_t att_len, size_t *frame_len_out)
{
    if (rx == NULL || att_value == NULL ||
        att_len <= LM_BLE_FRAG_HEADER_BYTES) {
        return LM_BLE_RX_ERROR; /* header plus at least 1 payload byte */
    }
    uint8_t b0 = att_value[0];
    uint8_t version = (uint8_t)(b0 >> 6);
    uint8_t channel = (uint8_t)((b0 >> 4) & 0x03u);
    bool first = (b0 & FRAG_FLAG_FIRST) != 0;
    bool last = (b0 & FRAG_FLAG_LAST) != 0;
    if (version != LM_BLE_FRAG_VERSION || channel != (uint8_t)rx->channel ||
        (b0 & 0x0Cu) != 0 || att_value[1] != 0) {
        return rx_fail(rx);
    }
    uint16_t frame_id = (uint16_t)((att_value[2] << 8) | att_value[3]);
    size_t index = (size_t)((att_value[4] << 8) | att_value[5]);
    size_t total_len = (size_t)((att_value[6] << 8) | att_value[7]);
    size_t payload_len = att_len - LM_BLE_FRAG_HEADER_BYTES;
    if (total_len == 0 || total_len > rx->capacity ||
        payload_len > total_len) {
        return rx_fail(rx);
    }

    bool restarted = false;
    if (first) {
        if (index != 0) {
            return rx_fail(rx);
        }
        if (rx->active && frame_id == rx->frame_id &&
            total_len == rx->total_len) {
            return LM_BLE_RX_DUPLICATE; /* retransmitted FIRST, ignore */
        }
        if (rx->active) {
            rx->dropped_frames++;
            restarted = true;
        }
        rx->active = true;
        rx->frame_id = frame_id;
        rx->total_len = total_len;
        rx->received_len = 0;
        rx->next_index = 0;
        rx->fragment_len = payload_len;
    } else {
        if (!rx->active || frame_id != rx->frame_id ||
            total_len != rx->total_len) {
            return rx_fail(rx); /* continuation of nothing we started */
        }
        if (index < rx->next_index) {
            return LM_BLE_RX_DUPLICATE;
        }
        if (index > rx->next_index) {
            return rx_fail(rx); /* gap on a reliable ordered link */
        }
    }

    /* Size discipline: non-last fragments are all the first fragment's
     * length; LAST is set exactly when the frame completes. The sender
     * fills to the negotiated capacity, but the receiver derives the
     * fragment size from the first fragment so an MTU change between
     * frames (or a smaller peer write limit) cannot desync it. */
    bool completes = rx->received_len + payload_len == rx->total_len;
    if (rx->received_len + payload_len > rx->total_len || last != completes) {
        return rx_fail(rx);
    }
    if (!last && payload_len != rx->fragment_len) {
        return rx_fail(rx);
    }
    if (last && payload_len > rx->fragment_len) {
        return rx_fail(rx);
    }

    memcpy(rx->buffer + rx->received_len,
           att_value + LM_BLE_FRAG_HEADER_BYTES, payload_len);
    rx->received_len += payload_len;
    rx->next_index++;

    if (!last) {
        return restarted ? LM_BLE_RX_RESTARTED : LM_BLE_RX_IN_PROGRESS;
    }
    if (frame_len_out != NULL) {
        *frame_len_out = rx->total_len;
    }
    lm_ble_rx_reset(rx);
    return LM_BLE_RX_COMPLETE;
}
