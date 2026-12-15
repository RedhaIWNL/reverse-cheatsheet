#!/usr/bin/env bash
# Shared helpers for the local rev-automation wrappers.
# Sourced by automation/{ghidra-auto,gdb-rev,android-lab,ghidra-decompile}.

REV_COMMON_SELF="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
REV_AUTOMATION_HOME="$(cd "$(dirname "$REV_COMMON_SELF")/../.." && pwd)"
REV_CONFIG_FILE="${REV_AUTOMATION_CONFIG:-$HOME/.config/rev-automation/config.env}"
if [[ -f "$REV_CONFIG_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$REV_CONFIG_FILE"
fi

REV_STATE_DIR="${REV_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/rev-automation}"
REV_CACHE_DIR="${REV_CACHE_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/rev-automation}"

# Ghidra defaults
: "${GHIDRA_HOME:=$HOME/Downloads/ghidra_11.4.2_PUBLIC}"
: "${GHIDRA_PROJECTS_DIR:=$HOME/rev-work/ghidra}"
: "${GHIDRA_MAXMEM:=4G}"

# GDB defaults
: "${GDB_HELPERS_FILE:=$REV_AUTOMATION_HOME/scripts/dynamic/gdb_rev.gdb}"

# Android defaults
: "${ANDROID_SDK_ROOT:=$HOME/Android/Sdk}"
: "${ANDROID_AVD_HOME:=$HOME/.config/.android/avd}"
: "${ANDROID_AVD_NAME:=rev-root}"
: "${ANDROID_SYSTEM_IMAGE:=system-images;android-33;google_apis;x86_64}"
: "${ANDROID_SERIAL:=emulator-5554}"
: "${ANDROID_EMULATOR_PORT:=5554}"
: "${ANDROID_RAM_MB:=2048}"
: "${ANDROID_CORES:=2}"
: "${ANDROID_GPU:=swiftshader_indirect}"
: "${ANDROID_HEADLESS:=0}"
: "${ANDROID_WRITABLE_SYSTEM:=1}"
: "${ANDROID_BOOT_TIMEOUT:=300}"

# Burp defaults
: "${BURP_EXEC:=$HOME/BurpSuite/BurpSuite}"
: "${BURP_PROJECTS_DIR:=$HOME/rev-work/burp}"
: "${BURP_PROJECT_FILE:=$BURP_PROJECTS_DIR/rev-lab.burp}"
: "${BURP_PROXY_PORT:=8080}"
: "${BURP_START_TIMEOUT:=120}"
: "${BURP_EXTRA_ARGS:=}"

# Frida defaults
: "${FRIDA_VENV:=$REV_CACHE_DIR/frida-venv}"
: "${FRIDA_SERVER_DIR:=$REV_STATE_DIR/frida}"
: "${FRIDA_SERVER_PATH:=/data/local/tmp/frida-server}"

export ANDROID_SDK_ROOT ANDROID_AVD_HOME ANDROID_AVD_NAME ANDROID_SERIAL
export ANDROID_EMULATOR_PORT ANDROID_RAM_MB ANDROID_CORES ANDROID_GPU ANDROID_HEADLESS ANDROID_BOOT_TIMEOUT
export ANDROID_WRITABLE_SYSTEM

rev_info() { printf '[i] %s\n' "$*"; }
rev_ok()   { printf '[+] %s\n' "$*"; }
rev_warn() { printf '[!] %s\n' "$*" >&2; }
rev_die()  { printf '[x] %s\n' "$*" >&2; exit 1; }

rev_require_cmd() {
  command -v "$1" >/dev/null 2>&1 || rev_die "required command not found: $1"
}

rev_abs() {
  # Absolute path even if the target does not exist yet.
  realpath -m -- "$1"
}

rev_sanitize() {
  printf '%s' "$1" | sed 's/[^A-Za-z0-9._-]/_/g'
}

rev_mem_available_mb() {
  awk '/MemAvailable:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0
}

rev_is_listening() {
  # rev_is_listening PORT [HOST] -- uses `ss` if present, else a TCP connect via bash.
  local port="$1" host="${2:-127.0.0.1}" probe="${REV_PROBE_HOST:-${2:-127.0.0.1}}"
  if command -v ss >/dev/null 2>&1 && ss -ltnH "sport = :$port" 2>/dev/null | grep -q .; then
    return 0
  fi
  timeout 1 bash -c "exec 3<>/dev/tcp/${probe}/$port" 2>/dev/null
}

rev_adb() {
  "$ANDROID_SDK_ROOT/platform-tools/adb" -s "$ANDROID_SERIAL" "$@"
}

rev_device_online() {
  [[ -x "$ANDROID_SDK_ROOT/platform-tools/adb" ]] || return 1
  "$ANDROID_SDK_ROOT/platform-tools/adb" -s "$ANDROID_SERIAL" get-state 2>/dev/null | grep -q '^device$'
}
