#!/bin/bash
# scripts/rootload.sh <slide_base_hex> [tag] — bake the KSU LKM for the current
# boot's slide and load it through the rootd daemon. Assumes the chain already
# reached STAGE=done in THIS boot (caller must have checked uptime monotonic).
set -e
SLIDE="$1"; TAG="${2:-rl}"
REPO=/g/Brands/vivo/Y系列/y7s-adapt
export MSYS_NO_PATHCONV=1
cd "$REPO"
DELTA=$(python -c "print(hex(int('$SLIDE',16) - 0xffffff8009eaa630))")
echo "slide_base=$SLIDE delta=$DELTA tag=$TAG"
python tools/und_abs.py --in build/ksu-src/kernelsu-y7s.ko \
  --out "build/ksu-src/ksu-$TAG.ko" --slide "$DELTA" 2>&1 | tail -1
python tools/mk_ext2_xattr.py "build/ksu-src/ksu-$TAG.ko" "build/ksu-$TAG.img" \
  kernelsu-y7s.ko u:object_r:vendor_file:s0 2>&1 | tail -1
rmdir /tmp/y7s-device.lock.d 2>/dev/null || true
timeout 60 scripts/devlock.sh scripts/y7adb.sh push "build/ksu-$TAG.img" "/sdcard/ksu-$TAG.img" 2>&1 | tail -1
Y7S_PREFIX=debug.y7sf timeout 60 python tools/y7s_rootd.py run "loopmount /data/media/0/ksu-$TAG.img /dev/$TAG ext2" 2>&1 | tail -1
Y7S_PREFIX=debug.y7sf timeout 60 python tools/y7s_rootd.py run "insmod /dev/$TAG/kernelsu-y7s.ko" 2>&1 | tail -1
sleep 5
echo -n "dbg_rb="; Y7S_PREFIX=debug.y7sf timeout 45 python tools/y7s_rootd.py run "cat /sys/module/kernelsu/parameters/dbg_rb" 2>&1 | tail -1
