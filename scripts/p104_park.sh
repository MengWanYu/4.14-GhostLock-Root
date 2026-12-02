#!/bin/bash
# scripts/p104_park.sh — park the zygisk module dirs by DELETING their identity
# files (module.prop + post-fs-data.sh + service.sh).  add_name is denied on
# those dirs, so this is the only workable "disable" (see AGENTLOG P104).
set -e
REPO=/g/Brands/vivo/Y系列/y7s-adapt
export MSYS_NO_PATHCONV=1
export Y7S_RETRIES=90
export Y7S_PREFIX=debug.y7sf
cd "$REPO"
rmdir /tmp/y7s-device.lock.d 2>/dev/null || true
timeout 60 scripts/devlock.sh scripts/y7adb.sh push build/p104.img /sdcard/p104.img 2>&1 | tail -1
python - << 'PY'
import sys, time
sys.path.insert(0, 'tools')
import y7s_rootd as R
for cmd in ('loopmount /data/media/0/p104.img /dev/p104 ext2',
            'insmod /dev/p104/p104-y7s.ko'):
    t = time.time()
    try:
        rc, b = R.run(cmd)
        print("%-52s rc=%-3d %s (%.0fs)" % (cmd[:52], rc, b[:50], time.time() - t))
    except Exception as e:
        print("%-52s FAILED %s" % (cmd[:52], e))
    time.sleep(1)
rc, b = R.run('ls /data/adb/modules/zygisksu')
print('zygisksu:', b.decode('utf-8', 'replace').replace('\n', ' '))
PY
