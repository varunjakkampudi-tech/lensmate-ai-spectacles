idf_component_register(
    SRCS "app_main.c"
    INCLUDE_DIRS "."
    # Explicit: app_main.c includes esp_log.h, esp_timer.h, FreeRTOS headers.
    REQUIRES lm_core log esp_timer freertos
)
