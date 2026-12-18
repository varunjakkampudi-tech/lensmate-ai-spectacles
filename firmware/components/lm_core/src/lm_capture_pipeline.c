#include "lm_capture_pipeline.h"

#include <string.h>

/* See lm_capture_pipeline.h. Pure logic: no sensor, no storage, no
 * transport, no allocation. */

static uint16_t clamp_u16(uint16_t value, uint16_t ceiling)
{
    if (value == 0 || value > ceiling) {
        return ceiling;
    }
    return value;
}

static uint8_t clamp_quality(uint8_t requested, uint8_t min_quality)
{
    if (requested == 0) {
        return LM_CAPTURE_DEFAULT_QUALITY;
    }
    if (requested < min_quality) {
        return min_quality; /* higher quality than allowed: cap it */
    }
    if (requested > LM_CAPTURE_MAX_QUALITY) {
        return LM_CAPTURE_MAX_QUALITY;
    }
    return requested;
}

static size_t clamp_chunk_bytes(size_t requested)
{
    if (requested == 0) {
        return LM_CAPTURE_DEFAULT_CHUNK_BYTES;
    }
    if (requested < LM_CAPTURE_MIN_CHUNK_BYTES) {
        return LM_CAPTURE_MIN_CHUNK_BYTES;
    }
    if (requested > LM_PROTOCOL_MAX_CHUNK_DATA_BYTES) {
        return LM_PROTOCOL_MAX_CHUNK_DATA_BYTES;
    }
    return requested;
}

lm_err_t lm_capture_plan(const lm_capture_request_t *request,
                         const lm_capture_gate_t *gate,
                         lm_capture_config_t *out)
{
    if (out == NULL) {
        return LM_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    if (request == NULL || gate == NULL) {
        return LM_ERR_INVALID;
    }

    uint16_t width_ceiling;
    uint16_t height_ceiling;
    uint8_t min_quality;
    size_t max_jpeg_bytes;
    uint32_t trigger_window_ms;
    switch (request->purpose) {
    case LM_CAPTURE_PURPOSE_ASK_VISION:
        if (request->trigger != LM_CAPTURE_TRIGGER_ASK_SESSION ||
            request->session_id == 0 ||
            request->session_id != gate->active_session_id) {
            return LM_ERR_INVALID; /* no owner-started ask session */
        }
        width_ceiling = LM_CAPTURE_ASK_MAX_WIDTH;
        height_ceiling = LM_CAPTURE_ASK_MAX_HEIGHT;
        min_quality = LM_CAPTURE_ASK_MIN_QUALITY;
        max_jpeg_bytes = LM_CAPTURE_ASK_MAX_JPEG_BYTES;
        trigger_window_ms = LM_CAPTURE_ASK_TRIGGER_WINDOW_MS;
        break;
    case LM_CAPTURE_PURPOSE_PHOTO:
        if (request->trigger != LM_CAPTURE_TRIGGER_BUTTON_LONG) {
            return LM_ERR_INVALID; /* photo needs the deliberate press */
        }
        width_ceiling = LM_CAPTURE_PHOTO_MAX_WIDTH;
        height_ceiling = LM_CAPTURE_PHOTO_MAX_HEIGHT;
        min_quality = LM_CAPTURE_PHOTO_MIN_QUALITY;
        max_jpeg_bytes = LM_CAPTURE_PHOTO_MAX_JPEG_BYTES;
        trigger_window_ms = LM_CAPTURE_PHOTO_TRIGGER_WINDOW_MS;
        break;
    default:
        return LM_ERR_INVALID;
    }

    /* Stale authorisation: unsigned subtraction is wraparound-safe
     * for windows far below 2^31 ms. A press "from the future"
     * (clock mix-up) reads as a huge age and is refused. */
    uint32_t age_ms = gate->now_ms - request->authorized_at_ms;
    if (age_ms > trigger_window_ms) {
        return LM_ERR_INVALID;
    }

    /* Privacy before link, as in state_machine.c start_session():
     * the ask flow records the question, so mute refuses it. A
     * photo uses no microphone and is allowed while muted. */
    if (request->purpose == LM_CAPTURE_PURPOSE_ASK_VISION && gate->muted) {
        return LM_ERR_MUTED;
    }
    if (!gate->connected || !gate->session_authenticated) {
        return LM_ERR_DISCONNECTED; /* nowhere for unsaved media to go */
    }
    if (gate->busy) {
        return LM_ERR_INVALID; /* one capture at a time, never queued */
    }

    out->purpose = request->purpose;
    out->max_width = clamp_u16(request->requested_width, width_ceiling);
    out->max_height = clamp_u16(request->requested_height, height_ceiling);
    out->jpeg_quality = clamp_quality(request->requested_quality, min_quality);
    out->max_jpeg_bytes = max_jpeg_bytes;
    out->chunk_bytes = clamp_chunk_bytes(request->requested_chunk_bytes);
    return LM_OK;
}

/* JPEG segment walk. Markers are 0xFF followed by a non-zero byte;
 * 0xFF padding bytes may precede the marker byte. Standalone markers
 * (TEM, RSTn, SOI, EOI) carry no length; every other segment starts
 * with a big-endian length that includes its own two bytes. */
static bool is_sof_marker(uint8_t marker)
{
    /* SOF0/1/2 (baseline/extended/progressive). 0xC4 (DHT), 0xC8
     * (JPG), 0xCC (DAC) are not frame headers. */
    return marker == 0xC0 || marker == 0xC1 || marker == 0xC2;
}

lm_err_t lm_capture_inspect_jpeg(const uint8_t *jpeg, size_t len,
                                 const lm_capture_config_t *config,
                                 lm_jpeg_info_t *info_out)
{
    if (info_out != NULL) {
        memset(info_out, 0, sizeof(*info_out));
    }
    if (jpeg == NULL || config == NULL || info_out == NULL ||
        config->max_width == 0 || config->max_height == 0 ||
        config->max_jpeg_bytes == 0) {
        return LM_ERR_INVALID;
    }
    if (len > config->max_jpeg_bytes) {
        return LM_ERR_INVALID; /* over the planned byte cap */
    }
    /* Smallest plausible frame: SOI + one segment + EOI. */
    if (len < 6 || jpeg[0] != 0xFF || jpeg[1] != 0xD8 ||
        jpeg[len - 2] != 0xFF || jpeg[len - 1] != 0xD9) {
        return LM_ERR_CORRUPT;
    }

    size_t pos = 2; /* past SOI */
    bool have_sof = false;
    bool have_sos = false;
    uint16_t width = 0;
    uint16_t height = 0;
    while (pos + 1 < len) {
        if (jpeg[pos] != 0xFF) {
            return LM_ERR_CORRUPT;
        }
        size_t marker_pos = pos + 1;
        while (marker_pos < len && jpeg[marker_pos] == 0xFF) {
            marker_pos++; /* padding */
        }
        if (marker_pos >= len) {
            return LM_ERR_CORRUPT;
        }
        uint8_t marker = jpeg[marker_pos];
        pos = marker_pos + 1;
        if (marker == 0x00 || marker == 0xD8) {
            return LM_ERR_CORRUPT; /* stuffed byte / nested SOI */
        }
        if (marker == 0xD9) {
            break; /* EOI: valid only as the final two bytes */
        }
        if (marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
            continue; /* standalone, no payload */
        }
        if (pos + 2 > len) {
            return LM_ERR_CORRUPT;
        }
        size_t segment_len = ((size_t)jpeg[pos] << 8) | jpeg[pos + 1];
        if (segment_len < 2 || pos + segment_len > len) {
            return LM_ERR_CORRUPT;
        }
        if (is_sof_marker(marker)) {
            /* length(2) precision(1) height(2) width(2) components(1) */
            if (segment_len < 8 || have_sof) {
                return LM_ERR_CORRUPT;
            }
            height = (uint16_t)(((uint16_t)jpeg[pos + 3] << 8) |
                                jpeg[pos + 4]);
            width = (uint16_t)(((uint16_t)jpeg[pos + 5] << 8) |
                               jpeg[pos + 6]);
            if (width == 0 || height == 0) {
                return LM_ERR_CORRUPT;
            }
            have_sof = true;
        }
        if (marker == 0xDA) { /* SOS: entropy data follows to EOI */
            have_sos = true;
            break;
        }
        pos += segment_len;
    }

    if (!have_sof || !have_sos) {
        return LM_ERR_CORRUPT;
    }
    if (width > config->max_width || height > config->max_height) {
        return LM_ERR_INVALID; /* driver exceeded the planned caps */
    }
    info_out->width = width;
    info_out->height = height;
    info_out->bytes = len;
    return LM_OK;
}

void lm_capture_transfer_init(lm_capture_transfer_t *transfer)
{
    if (transfer != NULL) {
        memset(transfer, 0, sizeof(*transfer));
    }
}

lm_err_t lm_capture_transfer_begin(lm_capture_transfer_t *transfer,
                                   const lm_capture_config_t *config,
                                   size_t jpeg_len, uint32_t session_id)
{
    if (transfer == NULL || config == NULL) {
        return LM_ERR_INVALID;
    }
    if (transfer->active) {
        return LM_ERR_INVALID; /* single-flight; never queue captures */
    }
    if (jpeg_len == 0 || jpeg_len > config->max_jpeg_bytes ||
        config->chunk_bytes == 0 ||
        config->chunk_bytes > LM_PROTOCOL_MAX_CHUNK_DATA_BYTES ||
        (config->purpose != LM_CAPTURE_PURPOSE_ASK_VISION &&
         config->purpose != LM_CAPTURE_PURPOSE_PHOTO)) {
        return LM_ERR_INVALID;
    }
    lm_chunk_plan_t plan;
    if (!lm_chunk_plan_init(&plan, jpeg_len, config->chunk_bytes) ||
        plan.chunk_count == 0 ||
        plan.chunk_count > LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER) {
        return LM_ERR_INVALID;
    }
    transfer->chunks = plan;
    transfer->next_index = 0;
    transfer->session_id = session_id;
    transfer->purpose = config->purpose;
    transfer->active = true;
    transfer->complete = false;
    return LM_OK;
}

lm_err_t lm_capture_transfer_next(lm_capture_transfer_t *transfer,
                                  const lm_capture_gate_t *gate,
                                  size_t *offset_out, size_t *len_out)
{
    if (offset_out != NULL) {
        *offset_out = 0;
    }
    if (len_out != NULL) {
        *len_out = 0;
    }
    if (transfer == NULL || gate == NULL || offset_out == NULL ||
        len_out == NULL || !transfer->active) {
        return LM_ERR_INVALID;
    }
    /* Fail closed mid-transfer: a dead/changed session or mute-on
     * during an ask discards the unsaved capture instead of sending
     * more of it. The caller zeroizes its copy via abort(). */
    if (!gate->connected || !gate->session_authenticated ||
        (transfer->purpose == LM_CAPTURE_PURPOSE_ASK_VISION &&
         gate->active_session_id != transfer->session_id)) {
        transfer->active = false;
        return LM_ERR_DISCONNECTED;
    }
    if (transfer->purpose == LM_CAPTURE_PURPOSE_ASK_VISION && gate->muted) {
        transfer->active = false;
        return LM_ERR_MUTED;
    }
    if (transfer->next_index >= transfer->chunks.chunk_count) {
        transfer->active = false;
        transfer->complete = true;
        return LM_OK; /* *len_out == 0: all chunks handed out */
    }
    if (!lm_chunk_plan_get(&transfer->chunks, transfer->next_index,
                           offset_out, len_out)) {
        transfer->active = false;
        return LM_ERR_CORRUPT; /* plan/cursor disagreement: stop */
    }
    transfer->next_index++;
    if (transfer->next_index >= transfer->chunks.chunk_count) {
        transfer->complete = true;
    }
    return LM_OK;
}

void lm_capture_transfer_abort(lm_capture_transfer_t *transfer,
                               uint8_t *owned_jpeg, size_t owned_len)
{
    if (owned_jpeg != NULL && owned_len > 0) {
        volatile uint8_t *p = owned_jpeg;
        for (size_t i = 0; i < owned_len; i++) {
            p[i] = 0;
        }
    }
    if (transfer != NULL) {
        memset(transfer, 0, sizeof(*transfer));
    }
}
