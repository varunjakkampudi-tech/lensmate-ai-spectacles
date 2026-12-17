# lm_core: pure logic (state machine, debounce, power, CRC, chunking) plus
# hardware modules guarded by ESP_PLATFORM. The same sources compile on
# host for firmware/host-tests.
idf_component_register(
    SRCS
        "src/audio_bus.c"
        "src/board.c"
        "src/button.c"
        "src/camera.c"
        "src/lm_chunk.c"
        "src/lm_crc.c"
        "src/mic.c"
        "src/mute.c"
        "src/power.c"
        "src/protocol_consts.c"
        "src/radio.c"
        "src/speaker.c"
        "src/state_machine.c"
        "src/storage_none.c"
    INCLUDE_DIRS "include"
    # TODO(bench): confirm component names on first ESP-IDF build.
    # espressif__esp32-camera comes from idf_component.yml in this folder.
    REQUIRES driver esp_event esp_netif nvs_flash espressif__esp32-camera
)
