#!/bin/bash
# devlock.sh — serialize all device access across agents (R7), mkdir-based lock.
# usage: devlock.sh <command...>
D=/tmp/y7s-device.lock.d
i=0
while ! mkdir "$D" 2>/dev/null; do
  i=$((i+1))
  if [ "$i" -gt 240 ]; then echo "devlock: busy >120s, abort" >&2; exit 8; fi
  sleep 0.5
done
trap 'rmdir "$D" 2>/dev/null' EXIT INT TERM
"$@"
