echo 0 > /proc/sys/kernel/panic_on_oops
echo "pzo=$(cat /proc/sys/kernel/panic_on_oops)"
rm -f /data/adb/modules/zygisksu/disable /data/adb/modules/zygisk_lsposed/disable
echo "--- flags now:"; ls /data/adb/modules/zygisksu/disable /data/adb/modules/zygisk_lsposed/disable 2>&1
echo "--- ksud post-fs-data (real root)"
timeout 90 /data/adb/ksud post-fs-data 2>&1 | tail -40
echo "pfd_rc=$?"
echo "--- ps after"
ps -A 2>/dev/null | grep -aE 'zygote|zygisk|zn-'
echo "--- zygisksu module.prop"
cat /data/adb/modules/zygisksu/module.prop 2>&1
echo "--- uptime=$(cut -d' ' -f1 /proc/uptime)"
