echo 1 > /data/adb/zygisksu/klog; chmod 644 /data/adb/zygisksu/klog
ln -sf /data/adb/modules/zygisksu/bin/zygiskd /data/local/tmp/znctl
echo "=== status"; /data/local/tmp/znctl status 2>&1 | head -20
echo "=== start"; /data/local/tmp/znctl start 2>&1 | head -20; echo "rc=$?"
sleep 6
echo "=== status2"; /data/local/tmp/znctl status 2>&1 | head -20
echo "=== dump"; /data/local/tmp/znctl dump-zn -sa 2>&1 | head -30
echo "=== ps"; ps -A 2>/dev/null | grep -aE 'zygisk|zn-'
echo "=== module.prop"; cat /data/adb/modules/zygisksu/module.prop
