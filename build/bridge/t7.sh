D=/data/adb/zygisksu
echo "=== .abort_msg"; cat $D/.abort_msg 2>&1; echo
echo "=== .magic"; cat $D/.magic 2>&1; echo
echo "=== znctx"; cat $D/znctx 2>&1
echo "=== modules_info"; cat $D/modules_info 2>&1
echo "=== zygiskd help"; /data/adb/modules/zygisksu/bin/zygiskd --help 2>&1 | head -20
echo "=== zygiskd version"; /data/adb/modules/zygisksu/bin/zygiskd version 2>&1 | head -5
echo "=== klog flag"; ls -la $D/klog 2>&1
