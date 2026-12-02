#!/system/bin/sh
LOG=/data/local/tmp/y7s-cmd.log
while true; do
  if [ -s /data/local/tmp/y7s-req.sh ]; then
    mv /data/local/tmp/y7s-req.sh /data/local/tmp/y7s-req.run 2>/dev/null
    if [ -s /data/local/tmp/y7s-req.run ]; then
      (
        echo "### start $(date) up=$(cut -d" " -f1 /proc/uptime)" >> $LOG
        sh /data/local/tmp/y7s-req.run >> $LOG 2>&1
        echo "### rc=$? end" >> $LOG
        rm -f /data/local/tmp/y7s-req.run
        chmod 666 $LOG 2>/dev/null
      ) &
    fi
  fi
  sleep 2
done
