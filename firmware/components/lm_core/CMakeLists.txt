# lm_core: pure logic (state machine, debounce, power, CRC, chunking) plus
# hardware modules guarded by ESP_PLATFORM. The same sources compile on
# host for firmware/host-tests.
idf_component_register(
    SRCS
        "src/audio_bus.c"
        "src/audio_frame.c"
        "src/board.c"
        "src/button.c"
        "src/camera.c"
        "src/lm_ble_frag.c"
        "src/lm_chunk.c"
        "src/lm_codec.c"
        "src/lm_crc.c"
        "src/lm_session_crypto.c"
        "src/mic.c"
        "src/mute.c"
        "src/power.c"
        "src/protocol_consts.c"
        "src/radio.c"
        "src/speaker.c"
        "src/state_machine.c"
        "src/storage_none.c"
    INCLUDE_DIRS "include"
    # Standard ESP-IDF 5.x component names; espressif__esp32-camera is the
    # managed component from idf_component.yml in this folder. First real
    # idf.py build (scripts/build-idf.sh) is what proves these resolve.
    REQUIRES bt driver esp_common esp_event esp_netif freertos log
             mbedtls nvs_flash
             espressif__esp32-camera
)
