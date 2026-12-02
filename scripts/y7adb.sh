#!/bin/bash
# y7adb.sh — adb wrapper that refuses to touch anything but the y7s unit.
# Usage: y7adb.sh <adb args...>
SER=<DEV_SERIAL>
ADB=/c/Users/<USER>/Desktop/platform-tools/adb
if ! "$ADB" -s "$SER" get-state >/dev/null 2>&1; then
  echo "y7adb: device $SER not online — abort (protects other devices)" >&2
  exit 9
fi
exec "$ADB" -s "$SER" "$@"
