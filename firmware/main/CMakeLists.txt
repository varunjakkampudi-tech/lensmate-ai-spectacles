idf_component_register(
    SRCS "app_main.c"
    INCLUDE_DIRS "."
    EMBED_FILES "digit_assets/digit-0.pcm" "digit_assets/digit-1.pcm"
                "digit_assets/digit-2.pcm" "digit_assets/digit-3.pcm"
                "digit_assets/digit-4.pcm" "digit_assets/digit-5.pcm"
                "digit_assets/digit-6.pcm" "digit_assets/digit-7.pcm"
                "digit_assets/digit-8.pcm" "digit_assets/digit-9.pcm"
    # Explicit: app_main.c includes esp_log.h, esp_timer.h, FreeRTOS and
    # nvs_flash.h (app_main owns nvs_flash_init; see app_main.c).
    REQUIRES lm_core log esp_timer freertos nvs_flash
)
