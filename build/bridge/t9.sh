D=/data/adb/zygisksu
rm -f $D/.abort_msg $D/.injecting
echo "--- cleared:"; ls $D
export KLOG_ENABLED=1
cd /data/adb/modules/zygisksu || exit 1
echo "--- daemon (75s cap)"
timeout 75 ./bin/zygiskd daemon 2>&1 | tail -30
echo "daemon_rc=$?"
echo "--- state after"; ls -la $D
echo "--- abort?"; cat $D/.abort_msg 2>&1
echo "--- status"; /data/local/tmp/znctl status 2>&1|head -12
echo "--- ps"; ps -A 2>/dev/null|grep -aE 'zygisk|zn-'
