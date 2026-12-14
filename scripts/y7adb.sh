#!/bin/bash
# y7adb.sh — adb wrapper pinned to exactly one device.
#
# Usage:  Y7S_SERIAL=<serial> scripts/y7adb.sh <adb args...>
#
# Environment:
#   Y7S_SERIAL   required. Target device serial. Also readable from .env.local
#                at the repository root (that file is git-ignored).
#   ADB          optional. Path to the adb binary. Defaults to `adb` on PATH.
#
# The wrapper refuses to run if the target is not online, so a mistyped serial
# can never fall through to whatever else is plugged into the machine.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
[ -f "$ROOT/.env.local" ] && . "$ROOT/.env.local"

SER="${Y7S_SERIAL:-}"
ADB="${ADB:-adb}"

if [ -z "$SER" ]; then
  cat >&2 <<'EOF'
y7adb: Y7S_SERIAL is not set.

  export Y7S_SERIAL=<your device serial>
  # or create .env.local at the repository root containing:
  #   Y7S_SERIAL=<your device serial>
  #   ADB=/path/to/adb
EOF
  exit 2
fi

if ! command -v "$ADB" >/dev/null 2>&1; then
  echo "y7adb: adb not found: $ADB" >&2
  exit 3
fi

if ! "$ADB" -s "$SER" get-state >/dev/null 2>&1; then
  echo "y7adb: device $SER not online — abort (protects other attached devices)" >&2
  exit 9
fi

exec "$ADB" -s "$SER" "$@"
