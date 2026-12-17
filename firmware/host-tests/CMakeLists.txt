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

add_executable(lm_host_tests test_main.c test_protocol.c ${CORE_SRCS})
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
else()
    message(STATUS "OpenSSL not found: crypto vector tests not registered")
endif()
