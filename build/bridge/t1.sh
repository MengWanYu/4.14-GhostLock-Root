echo hello-from-bridge
id
grep -E "^Uid:" /proc/self/status
echo "ksud=$(ls -la /data/adb/ksud 2>&1)"
ls /data/adb/modules
