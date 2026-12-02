#!/system/bin/sh
LOG=/data/local/tmp/y7s-cmd.log
{
  echo "=== executor2 $(date) uptime=$(cat /proc/uptime)"
  id
  grep -E "^Uid:" /proc/self/status
} >> $LOG 2>&1
for d in /proc/[0-9]*; do
  c=$(tr "\0" " " < $d/cmdline 2>/dev/null)
  case "$c" in
    *y7s-bridge-loop*|*y7s-req.run*) kill -9 ${d#/proc/} 2>/dev/null ;;
  esac
done
chmod 666 $LOG 2>/dev/null
setsid nohup sh /data/local/tmp/y7s-bridge-loop.sh </dev/null >/dev/null 2>&1 &
