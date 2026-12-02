D=/data/adb/modules/zygisksu
cp /data/local/tmp/zn/post-fs-data.sh $D/post-fs-data.sh
cp /data/local/tmp/zn/service.sh $D/service.sh
cp /data/local/tmp/zn/module.prop $D/module.prop
cp /data/local/tmp/zn/sepolicy.rule $D/sepolicy.rule
chmod 755 $D/post-fs-data.sh $D/service.sh
rm -f $D/disable
echo "--- restored:"; ls -la $D/post-fs-data.sh $D/module.prop $D/disable 2>&1
echo "--- zygisksu state dir"; ls -la /data/adb/zygisksu 2>&1|head -10
echo "--- run zygiskd daemon (120s cap)"
cd $D && timeout 120 ./bin/zygiskd daemon 2>&1 | tail -40
echo "zygiskd_rc=$?"
echo "--- zygisksu state after"; ls -la /data/adb/zygisksu 2>&1|head
echo "--- module.prop after"; cat $D/module.prop
