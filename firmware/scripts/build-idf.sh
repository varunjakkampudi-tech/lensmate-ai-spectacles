#!/usr/bin/env bash
# ESP-IDF build for LensMate firmware. CI-ready: no hardware, no flashing.
#
# Usage:
#   firmware/scripts/build-idf.sh            # configure (if needed) + build
#   LM_IDF_CLEAN=1 firmware/scripts/build-idf.sh   # fullclean first
#
# Requires ESP-IDF 5.x. Either idf.py on PATH, or IDF_PATH set (the script
# sources $IDF_PATH/export.sh), or an install at ~/esp/esp-idf.
# In the espressif/idf Docker image IDF_PATH=/opt/esp/idf is preset.
#
# Fails (non-zero) when: ESP-IDF is missing, the build fails, the app
# binary is not produced, or the configure/build log reports unknown
# Kconfig options from sdkconfig.defaults (a renamed option must not be
# silently dropped -- that already happened once with camera options).
set -euo pipefail

FW_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$FW_DIR"

# --- Locate ESP-IDF -------------------------------------------------------
if ! command -v idf.py >/dev/null 2>&1; then
    for cand in "${IDF_PATH:-}" "$HOME/esp/esp-idf" /opt/esp/idf; do
        if [ -n "$cand" ] && [ -f "$cand/export.sh" ]; then
            # shellcheck disable=SC1091
            . "$cand/export.sh" >/dev/null
            break
        fi
    done
fi
if ! command -v idf.py >/dev/null 2>&1; then
    echo "error: idf.py not found. Install ESP-IDF 5.x, then either" >&2
    echo "  . \"\$HOME/esp/esp-idf/export.sh\"   # path depends on install" >&2
    echo "or set IDF_PATH. Host tests need none of this:" >&2
    echo "  make -C firmware/host-tests" >&2
    exit 1
fi
echo "Using $(idf.py --version 2>/dev/null || echo 'idf.py (version unknown)')"

# --- Safety invariants (cheap, runs before the slow build) ----------------
"$FW_DIR/scripts/check-invariants.sh"

# --- Configure + build ----------------------------------------------------
LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT

if [ "${LM_IDF_CLEAN:-0}" = "1" ]; then
    idf.py fullclean
fi
# set-target (re)generates sdkconfig from sdkconfig.defaults; only do it
# when there is no sdkconfig yet, so local menuconfig edits survive.
# In CI the checkout is fresh, so this always runs there.
if [ ! -f sdkconfig ]; then
    idf.py set-target esp32s3 2>&1 | tee "$LOG"
fi
idf.py build 2>&1 | tee -a "$LOG"

# --- Post-build checks ----------------------------------------------------
if grep -qiE "unknown (kconfig|config)|warning:.*CONFIG_[A-Z0-9_]+.*(unknown|not found|invalid)" "$LOG"; then
    echo "error: unknown Kconfig option(s) in log above; fix sdkconfig.defaults" >&2
    echo "       for this ESP-IDF / esp32-camera version instead of ignoring." >&2
    exit 1
fi
BIN="build/lensmate_firmware.bin"
if [ ! -f "$BIN" ]; then
    echo "error: $BIN not produced" >&2
    exit 1
fi
echo "OK: $BIN ($(stat -c%s "$BIN" 2>/dev/null || stat -f%z "$BIN") bytes)"
idf.py size || true
echo "Note: a green build proves compilation only -- not camera, audio,"
echo "radio, battery, or heat behaviour. See firmware/README.md bring-up."
