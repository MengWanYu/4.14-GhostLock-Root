#!/bin/bash
# scripts/rb.sh <local-script.sh> [timeout_s]
# Send a shell script through the y7s root bridge:
#   shell-side push -> /data/local/tmp/y7s-req.sh
#   root-side poller (/data/local/tmp/y7s-bridge-loop.sh, started by
#   /data/adb/service.d/00y7s-bridge.sh) picks it up and runs it as root,
#   appending to /data/local/tmp/y7s-cmd.log.
# Prints only the bytes this request produced.
set -u
REPO=/g/Brands/vivo/Y系列/y7s-adapt
export MSYS_NO_PATHCONV=1
cd "$REPO" || exit 1
SRC="$1"
TO="${2:-90}"
if [ ! -f "$SRC" ]; then echo "no such script: $SRC" >&2; exit 2; fi

sz() {
  rmdir /tmp/y7s-device.lock.d 2>/dev/null
  timeout 40 scripts/devlock.sh scripts/y7adb.sh shell \
    'stat -c %s /data/local/tmp/y7s-cmd.log 2>/dev/null || echo 0' 2>/dev/null \
    | tr -d '\r\n '
}

S0=$(sz); S0=${S0:-0}
case "$S0" in ''|*[!0-9]*) S0=0 ;; esac
timeout 60 scripts/devlock.sh scripts/y7adb.sh push "$SRC" /data/local/tmp/y7s-req.sh >/dev/null 2>&1

i=0
while [ "$i" -lt "$TO" ]; do
  i=$((i+2)); sleep 2
  S1=$(sz)
  case "$S1" in ''|*[!0-9]*) continue ;; esac
  if [ "$S1" -gt "$S0" ]; then
    rmdir /tmp/y7s-device.lock.d 2>/dev/null
    BODY=$(timeout 40 scripts/devlock.sh scripts/y7adb.sh shell \
      "tail -c +$((S0+1)) /data/local/tmp/y7s-cmd.log" 2>/dev/null | tr -d '\r')
    if printf '%s' "$BODY" | grep -q '### rc='; then
      printf '%s\n' "$BODY"
      exit 0
    fi
  fi
done
echo "TIMEOUT after ${TO}s (bridge not running? check /data/local/tmp/y7s-cmd.log)" >&2
exit 1
