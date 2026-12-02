#!/system/bin/sh
LOG=/data/local/tmp/y7s-cmd.log
{
  echo "=== exec-bridge up $(date) uptime=$(cat /proc/uptime)"
  id
  grep -E '^Uid:' /proc/self/status
  echo 0 > /proc/sys/kernel/panic_on_oops 2>/dev/null
  echo "pzo=$(cat /proc/sys/kernel/panic_on_oops 2>/dev/null) se=$(getenforce 2>/dev/null)"
} >> $LOG 2>&1
chmod 666 $LOG 2>/dev/null
setsid nohup sh /data/local/tmp/y7s-bridge-loop.sh </dev/null >/dev/null 2>&1 &
exit 0
