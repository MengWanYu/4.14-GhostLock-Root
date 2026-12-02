echo "=== post-fs-data.sh"; cat /data/adb/modules/zygisksu/post-fs-data.sh
echo "=== service.sh"; cat /data/adb/modules/zygisksu/service.sh
echo "=== logcat zygisk"
logcat -d -t 400 2>/dev/null | grep -a -i -E 'zygisk|zn-|zygiskd|lsposed|lspd' | tail -40
