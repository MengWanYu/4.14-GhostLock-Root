#!/system/bin/sh
# y7s root bridge  —  installed by scripts (Mistral Vibe, P99)
#
# Why: the GhostLock chain only lands ~1 boot in 3 and costs ~7 minutes, so
# every root operation used to pay that toll.  KernelSU runs
# /data/adb/service.d/*.sh as root on every boot, which gives us a *persistent*
# root channel for free.
#
# Two jobs:
#   1. safety valves -- panic_on_oops=0 (so an Oops degrades to a log line
#      instead of a 6-minute watchdog reboot) and SELinux permissive.
#   2. a command bridge -- any file dropped at /data/local/tmp/y7s-cmd.sh is
#      executed as root and its output lands in /data/local/tmp/y7s-out.txt.
#      /data/local/tmp is writable from plain `adb shell` (uid 2000), so this
#      removes the exploit chain from the critical path entirely.

LOG=/data/local/tmp/y7s-boot.log
CMD=/data/local/tmp/y7s-cmd.sh
OUT=/data/local/tmp/y7s-out.txt
BUSY=/data/local/tmp/y7s-cmd.busy

echo "0" > /proc/sys/kernel/panic_on_oops 2>/dev/null
setenforce 0 2>/dev/null

{
  echo "=== y7s rootbridge up: $(date) uptime=$(cat /proc/uptime)"
  echo -n "id: "; id
  echo -n "selinux: "; getenforce 2>&1
  echo -n "panic_on_oops: "; cat /proc/sys/kernel/panic_on_oops 2>&1
  echo -n "kernelsu: "; cat /sys/module/kernelsu/parameters/dbg_rb 2>&1
  echo "modules:"
  for m in /data/adb/modules/*/; do
    n=$(basename "$m")
    if [ -f "$m/disable" ]; then s=disabled; else s=enabled; fi
    echo "  $n $s"
  done
} >> "$LOG" 2>&1
chmod 666 "$LOG" 2>/dev/null

rm -f "$CMD" "$BUSY" "$OUT"
chmod 666 /data/local/tmp 2>/dev/null

while true; do
  if [ -f "$CMD" ] && [ ! -f "$BUSY" ]; then
    : > "$BUSY" 2>/dev/null
    sh "$CMD" > "$OUT" 2>&1
    echo "[exit=$?]" >> "$OUT"
    chmod 666 "$OUT" 2>/dev/null
    mv -f "$CMD" /data/local/tmp/y7s-cmd.done 2>/dev/null
    rm -f "$BUSY" 2>/dev/null
  fi
  sleep 2
done
