idf_component_register(
    SRCS "app_main.c"
    INCLUDE_DIRS "."
    # Explicit: app_main.c includes esp_log.h, esp_timer.h, FreeRTOS and
    # nvs_flash.h (app_main owns nvs_flash_init; see app_main.c).
    REQUIRES lm_core log esp_timer freertos nvs_flash
)
