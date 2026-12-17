#include "camera.h"

#include "board_config.h"

#ifdef ESP_PLATFORM
#include "esp_camera.h"
#include "esp_err.h"
#endif

lm_err_t lm_camera_capture_photo(lm_camera_frame_cb_t cb, void *ctx)
{
    if (cb == NULL) {
        return LM_ERR_INVALID;
    }
#ifdef ESP_PLATFORM
    /* WARNING: LM_CAM_* pins are unverified (board_config.h). Verify
     * against the Seeed schematic before enabling on hardware.
     * TODO(bench): sensor variant (OV2640 vs OV3660), frame size/quality
     * vs sign-reading quality and transfer time, PSRAM frame buffer,
     * grab mode, and per-capture init latency all need measurement. */
    camera_config_t config = {
        .pin_pwdn = LM_CAM_PIN_PWDN,
        .pin_reset = LM_CAM_PIN_RESET,
        .pin_xclk = LM_CAM_PIN_XCLK,
        .pin_sccb_sda = LM_CAM_PIN_SIOD,
        .pin_sccb_scl = LM_CAM_PIN_SIOC,
        .pin_d7 = LM_CAM_PIN_D7,
        .pin_d6 = LM_CAM_PIN_D6,
        .pin_d5 = LM_CAM_PIN_D5,
        .pin_d4 = LM_CAM_PIN_D4,
        .pin_d3 = LM_CAM_PIN_D3,
        .pin_d2 = LM_CAM_PIN_D2,
        .pin_d1 = LM_CAM_PIN_D1,
        .pin_d0 = LM_CAM_PIN_D0,
        .pin_vsync = LM_CAM_PIN_VSYNC,
        .pin_href = LM_CAM_PIN_HREF,
        .pin_pclk = LM_CAM_PIN_PCLK,
        .xclk_freq_hz = LM_CAM_XCLK_FREQ_HZ,
        .ledc_timer = LEDC_TIMER_0,
        .ledc_channel = LEDC_CHANNEL_0,
        .pixel_format = PIXFORMAT_JPEG,
        .frame_size = FRAMESIZE_UXGA, /* TODO(bench): quality target */
        .jpeg_quality = 10,           /* TODO(bench): size vs quality */
        .fb_count = 1,
        .fb_location = CAMERA_FB_IN_PSRAM,
        .grab_mode = CAMERA_GRAB_WHEN_EMPTY,
    };
    if (esp_camera_init(&config) != ESP_OK) {
        return LM_ERR_HW;
    }
    camera_fb_t *fb = esp_camera_fb_get();
    lm_err_t result = LM_ERR_HW;
    if (fb != NULL) {
        cb(fb->buf, fb->len, ctx);
        esp_camera_fb_return(fb);
        result = LM_OK;
    }
    /* Deinit immediately: sensor idle except during deliberate capture. */
    esp_camera_deinit();
    return result;
#else
    (void)ctx;
    return LM_ERR_NOT_SUPPORTED;
#endif
}

lm_err_t lm_camera_start_video(void)
{
    /* Not implemented: needs bench frame-rate/thermal/transfer data. */
    return LM_ERR_NOT_SUPPORTED;
}

lm_err_t lm_camera_stop_video(void)
{
    return LM_ERR_NOT_SUPPORTED;
}
