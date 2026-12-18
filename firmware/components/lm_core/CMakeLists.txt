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
        "src/lm_app.c"
        "src/lm_audio_codec.c"
        "src/lm_audio_task.c"
        "src/lm_ble_frag.c"
        "src/lm_capture_pipeline.c"
        "src/lm_chunk.c"
        "src/lm_codec.c"
        "src/lm_crc.c"
        "src/lm_json_validate.c"
        "src/lm_digit_assets.c"
        "src/lm_digit_prompt.c"
        "src/lm_media_negotiation.c"
        "src/lm_media_transfer.c"
        "src/lm_provisioning.c"
        "src/lm_protocol.c"
        "src/lm_pairing.c"
        "src/lm_pairing_flow.c"
        "src/lm_pairing_gesture.c"
        "src/lm_ed25519_sodium.c"
        "src/lm_identity_store.c"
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
    # espressif__libsodium is deliberately NOT here: the manifest's
    # default private requirement supplies its include path/link when
    # the component manager resolves it, and without it
    # lm_ed25519_sodium.c compiles to a fail-closed stub
    # (docs/ed25519-decision.md).
    REQUIRES bt driver esp_common esp_event esp_netif freertos log
             mbedtls nvs_flash
             espressif__esp32-camera
)

# Opt lm_ed25519_sodium.c into libsodium when its header is present
# (see that file: without the component it stays a fail-closed stub).
target_compile_definitions(${COMPONENT_LIB}
                           PRIVATE LM_ED25519_USE_LIBSODIUM=1)
