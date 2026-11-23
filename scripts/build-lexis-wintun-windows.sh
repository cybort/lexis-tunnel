#!/bin/sh
# Cross-compile the Wintun bind tool and helper for Windows. Does not load a driver.
set -eu
ROOT="${1:-$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)}"
WIN="$ROOT/public/agent/windows"
OUT="${2:-$ROOT/build/lexis-wintun-bind.exe}"
HELPER_OUT="${3:-$ROOT/build/lexis-wintun-helper.exe}"
ZIG="${LEXIS_ZIG:-}"
if [ -z "$ZIG" ]; then
  if command -v zig >/dev/null 2>&1; then
    ZIG="$(command -v zig)"
  elif [ -x /workspace/lexis-test/tools/zig-linux-x86_64-0.13.0/zig ]; then
    ZIG=/workspace/lexis-test/tools/zig-linux-x86_64-0.13.0/zig
  fi
fi
if [ -z "$ZIG" ] || [ ! -x "$ZIG" ]; then
  echo "BUILD_BLOCKED: no zig or other x86_64-windows-gnu toolchain (set LEXIS_ZIG)" >&2
  exit 2
fi
mkdir -p "$(dirname "$OUT")" "$(dirname "$HELPER_OUT")"
"$ZIG" cc -target x86_64-windows-gnu -std=c11 -Wall -Werror -Wno-unknown-pragmas \
  -I "$WIN" -I "$WIN/wintun/include" \
  -o "$OUT" \
  "$WIN/lexis-wintun-bind.c" \
  "$WIN/wintun-loader.c" \
  "$WIN/wintun-verify.c" \
  "$WIN/wintun-sha256.c" \
  "$WIN/wintun-signature.c" \
  -lwintrust -lcrypt32 -ladvapi32
echo "wrote $OUT"
"$ZIG" cc -target x86_64-windows-gnu -std=c11 -Wall -Werror -Wno-unknown-pragmas \
  -I "$WIN" -I "$WIN/wintun/include" \
  -o "$HELPER_OUT" \
  "$WIN/lexis-wintun-helper.c" \
  "$WIN/wintun-host-ops.c" \
  "$WIN/wintun-session.c" \
  "$WIN/wintun-ipc.c" \
  "$WIN/wintun-signature.c" \
  "$WIN/wintun-verify.c" \
  "$WIN/wintun-sha256.c" \
  "$WIN/wintun-loader.c" \
  "$WIN/wintun-native-ops.c" \
  -lwintrust -lcrypt32 -lws2_32 -ladvapi32
echo "wrote $HELPER_OUT"
