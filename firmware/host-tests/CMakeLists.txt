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

add_executable(lm_host_tests test_main.c ${CORE_SRCS})
target_include_directories(lm_host_tests PRIVATE ${CORE}/include)

enable_testing()
add_test(NAME lm_host_tests COMMAND lm_host_tests)
