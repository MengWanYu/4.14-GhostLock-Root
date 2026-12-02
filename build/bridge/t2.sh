echo "=== modules dir"
ls /data/adb/modules
echo "--- zygisksu ls"
ls -la /data/adb/modules/zygisksu 2>&1 | head -25
echo "--- zygisksu disable?"; ls -la /data/adb/modules/zygisksu/disable 2>&1
echo "--- lsposed ls"
ls -la /data/adb/modules/zygisk_lsposed 2>&1 | head -20
echo "--- lsposed module.prop"; cat /data/adb/modules/zygisk_lsposed/module.prop 2>&1
echo "--- zygisksu module.prop"; cat /data/adb/modules/zygisksu/module.prop 2>&1
echo "--- ps"; ps -A 2>/dev/null | grep -aE 'zygote|zygisk|zn-'
echo "--- settings"
echo "pzo=$(cat /proc/sys/kernel/panic_on_oops) se=$(getenforce)"
