#!/usr/bin/env bash
# Static safety-invariant checks for LensMate firmware. No ESP-IDF needed;
# safe to run in CI on every push. Fails non-zero on any violation.
# These mirror the host tests / compile-time asserts as a second net for
# edits that bypass them (e.g. a new file initialising the onboard mic).
set -euo pipefail
FW_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail=0
check_absent() { # description, pattern, paths...
    local desc="$1" pat="$2"; shift 2
    if grep -rnE "$pat" "$@" --exclude-dir=host-tests >/dev/null 2>&1; then
        echo "FAIL: $desc" >&2
        grep -rnE "$pat" "$@" --exclude-dir=host-tests >&2 || true
        fail=1
    fi
}
SRC=("$FW_DIR/main" "$FW_DIR/components")
# Onboard PDM mic must never be initialised (only external INMP441, whose
# VDD the physical mute switch cuts).
check_absent "onboard PDM mic enabled/initialised" \
    'LM_ONBOARD_PDM_MIC_ENABLED[[:space:]]+1|i2s_pdm|PDM_RX|pdm_rx' "${SRC[@]}"
# No capture light: LED pin never configured/driven, flag stays 0.
check_absent "capture light present" 'LM_CAPTURE_LIGHT_PRESENT[[:space:]]+1' "${SRC[@]}"
check_absent "onboard LED pin driven" \
    'gpio_(set_level|config)[^;]*LM_ONBOARD_LED_GPIO' "${SRC[@]}"
# No local media storage: flag 0 and no storage/media partition.
check_absent "local media storage enabled" \
    'LM_LOCAL_MEDIA_STORAGE_ENABLED[[:space:]]+1' "${SRC[@]}"
if grep -vE '^[[:space:]]*#' "$FW_DIR/partitions.csv" | \
   grep -qiE 'media|storage|fat|spiffs|littlefs|sdcard'; then
    echo "FAIL: media/storage partition in partitions.csv" >&2; fail=1
fi
# Bench-only forced-connected must never be defined in committed config.
check_absent "LM_BENCH_UNSAFE_FORCE_CONNECTED defined in config" \
    'LM_BENCH_UNSAFE_FORCE_CONNECTED' "$FW_DIR/sdkconfig.defaults" \
    "$FW_DIR/CMakeLists.txt" "$FW_DIR/main/CMakeLists.txt" \
    "$FW_DIR/components/lm_core/CMakeLists.txt"
# Bench-only plaintext identity storage must never be defined in
# committed config: without NVS encryption the identity seed is not
# persisted at all (docs/identity-key-storage.md).
check_absent "LM_IDENTITY_ALLOW_PLAINTEXT_BENCH defined in config" \
    'LM_IDENTITY_ALLOW_PLAINTEXT_BENCH' "$FW_DIR/sdkconfig.defaults" \
    "$FW_DIR/CMakeLists.txt" "$FW_DIR/main/CMakeLists.txt" \
    "$FW_DIR/components/lm_core/CMakeLists.txt"
# Opus backend stays disabled by default: LM_OPUS_USE_COMPONENT must
# not be defined in committed config until a verified, pinned ESP-IDF
# component lands in idf_component.yml (docs/opus-backend.md). The
# host system-libopus test binary opts in on its own command line,
# which is not committed config and not checked here.
# (Definition forms only: comments naming the macro to explain why it
# is absent are expected and must not trip this.)
check_absent "LM_OPUS_USE_COMPONENT defined in config" \
    '(-D|#define[[:space:]]+)LM_OPUS_USE_COMPONENT|LM_OPUS_USE_COMPONENT[[:space:]]*=' "$FW_DIR/sdkconfig.defaults" \
    "$FW_DIR/CMakeLists.txt" "$FW_DIR/main/CMakeLists.txt" \
    "$FW_DIR/components/lm_core/CMakeLists.txt" \
    "$FW_DIR/components/lm_core/idf_component.yml"
if [ "$fail" -ne 0 ]; then exit 1; fi
echo "OK: firmware safety invariants hold (no PDM mic, no capture light,"
echo "    no media partition, no forced-connected/plaintext-identity"
echo "    bench macros in committed config, Opus backend disabled)"
