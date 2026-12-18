# Host-test build (no ESP-IDF): cmake -S firmware/host-tests -B /tmp/lm-host
#                                   cmake --build /tmp/lm-host
#                                   ctest --test-dir /tmp/lm-host --output-on-failure
cmake_minimum_required(VERSION 3.16)
project(lensmate_firmware_host_tests C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
add_compile_options(-Wall -Wextra -Werror)

set(CORE ${CMAKE_CURRENT_SOURCE_DIR}/../components/lm_core)
file(GLOB CORE_SRCS ${CORE}/src/*.c)

add_executable(lm_host_tests test_main.c test_protocol.c
               test_json_validate.c test_boundaries.c test_media_transfer.c test_provisioning.c
               test_audio_codec_pairing.c test_pairing_flow.c
               test_media_negotiation.c
               ${CORE_SRCS})
target_include_directories(lm_host_tests PRIVATE ${CORE}/include)

enable_testing()
add_test(NAME lm_host_tests COMMAND lm_host_tests)

# Cross-language vector drift check against the JS protocol, when node
# is available (mirrors `make vectors-check`).
find_program(NODE_EXECUTABLE node)
if(NODE_EXECUTABLE)
    add_test(NAME lm_protocol_vectors_check
             COMMAND ${NODE_EXECUTABLE}
                     ${CMAKE_CURRENT_SOURCE_DIR}/vectors/generate-vectors.mjs
                     --check)
else()
    message(STATUS "node not found: JS vector drift check not registered")
endif()

# TEST-ONLY OpenSSL backend proving seal/open/sign/verify byte equality
# with the JS vectors. Never linked into firmware; skipped when OpenSSL
# development files are absent.
find_package(OpenSSL QUIET)
if(OpenSSL_FOUND)
    add_executable(lm_crypto_vector_tests test_crypto_openssl.c ${CORE_SRCS})
    target_include_directories(lm_crypto_vector_tests PRIVATE ${CORE}/include)
    target_link_libraries(lm_crypto_vector_tests PRIVATE OpenSSL::Crypto)
    add_test(NAME lm_crypto_vector_tests COMMAND lm_crypto_vector_tests)
    # Protocol-layer integration tests: simulated phone peer over a
    # fake transport, same TEST-ONLY OpenSSL backend pattern.
    add_executable(lm_protocol_layer_tests test_protocol_layer.c
                   ${CORE_SRCS})
    target_include_directories(lm_protocol_layer_tests
                               PRIVATE ${CORE}/include)
    target_link_libraries(lm_protocol_layer_tests
                          PRIVATE OpenSSL::Crypto)
    add_test(NAME lm_protocol_layer_tests
             COMMAND lm_protocol_layer_tests)
else()
    message(STATUS "OpenSSL not found: crypto vector/protocol-layer tests not registered")
endif()

# Production Ed25519 glue (lm_ed25519_sodium.c) against system
# libsodium, when installed. Only this target opts in via
# LM_ED25519_USE_LIBSODIUM; other host targets keep the fail-closed
# stub even on machines with libsodium present.
find_path(SODIUM_INCLUDE_DIR sodium.h)
find_library(SODIUM_LIBRARY sodium)
if(SODIUM_INCLUDE_DIR AND SODIUM_LIBRARY)
    add_executable(lm_ed25519_sodium_tests test_ed25519_sodium.c ${CORE_SRCS})
    target_include_directories(lm_ed25519_sodium_tests
                               PRIVATE ${CORE}/include ${SODIUM_INCLUDE_DIR})
    target_compile_definitions(lm_ed25519_sodium_tests
                               PRIVATE LM_ED25519_USE_LIBSODIUM=1)
    target_link_libraries(lm_ed25519_sodium_tests PRIVATE ${SODIUM_LIBRARY})
    add_test(NAME lm_ed25519_sodium_tests COMMAND lm_ed25519_sodium_tests)
else()
    message(STATUS "libsodium not found: Ed25519 glue tests not registered")
endif()

# Production Opus adapter (lm_opus_backend.c) against system
# libopus, when installed. Only this target opts in via
# LM_OPUS_USE_COMPONENT; other host targets keep the fail-closed
# stub even on machines with libopus present.
find_path(OPUS_INCLUDE_DIR opus/opus.h)
if(NOT OPUS_INCLUDE_DIR)
    find_path(OPUS_INCLUDE_DIR opus.h)
endif()
find_library(OPUS_LIBRARY opus)
if(OPUS_INCLUDE_DIR AND OPUS_LIBRARY)
    add_executable(lm_opus_backend_tests test_opus_backend.c ${CORE_SRCS})
    target_include_directories(lm_opus_backend_tests
                               PRIVATE ${CORE}/include ${OPUS_INCLUDE_DIR})
    target_compile_definitions(lm_opus_backend_tests
                               PRIVATE LM_OPUS_USE_COMPONENT=1)
    target_link_libraries(lm_opus_backend_tests PRIVATE ${OPUS_LIBRARY} m)
    add_test(NAME lm_opus_backend_tests COMMAND lm_opus_backend_tests)
else()
    message(STATUS "libopus not found: Opus backend tests not registered")
endif()
