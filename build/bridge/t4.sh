echo "uptime=$(cat /proc/uptime)"
ZP=$(pidof zygote64); echo "zygote64=$ZP"
for p in $ZP; do
  echo "maps zygisk=$(grep -ac -i zygisk /proc/$p/maps 2>/dev/null) lsposed=$(grep -ac -i lsposed /proc/$p/maps 2>/dev/null) riru=$(grep -ac -i riru /proc/$p/maps 2>/dev/null)"
  grep -a -i -E 'zygisk|lsposed' /proc/$p/maps 2>/dev/null | head -6
done
echo "=== ps"
ps -A 2>/dev/null | grep -aE 'zygisk|zn-|lspd|system_server'
echo "=== /data/adb/lspd"
ls -la /data/adb/lspd 2>&1 | head -12
echo "=== zygisksu dir"
ls /data/adb/modules/zygisksu/
echo "=== module.prop"; cat /data/adb/modules/zygisksu/module.prop
