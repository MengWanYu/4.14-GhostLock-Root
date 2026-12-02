#!/usr/bin/env python3
"""pstore_grab.py - pull the pstore console log through the rootd property channel.

Hard-won constraints (see AGENTLOG P101-P104):
  * one read of ~9000 B made the daemon die (writehex/readhex moves 44 bytes per
    property, so a big read is 200+ setprop calls in one shot). Keep chunks small.
  * the daemon also drops commands sent back to back; a short pause between
    reads keeps it healthy.
  * `bad meta` means the daemon is stale or gone -- retry once with a pause,
    then give up loudly instead of spinning.

Usage:
  python tools/pstore_grab.py                 # tail 8000 B of console-ramoops
  python tools/pstore_grab.py --tail 20000
  python tools/pstore_grab.py --out dumps/pstore-free/$(date +%m%d%H%M).bin
  python tools/pstore_grab.py --size          # just probe the file length
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import y7s_rootd as R  # noqa: E402

PATH = "/sys/fs/pstore/console-ramoops"
CHUNK = 1200          # decode size the daemon can move in one go
GAP = 0.6             # seconds between reads


def alive():
    try:
        return R.prop(R.PFX + ".daemon").strip() not in ("", "-")
    except Exception:
        return False


def rd(off, ln, tries=3):
    last = None
    for i in range(tries):
        try:
            rc, b = R.run("cat %s %d %d" % (PATH, off, ln))
            return b
        except Exception as e:      # bad meta -> stale daemon
            last = e
            time.sleep(2.0)
    raise RuntimeError("read at %d failed: %s" % (off, last))


def probe_size(hi=1 << 20):
    if not rd(0, 1):
        return 0
    lo = 0
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if rd(mid, 1):
            lo = mid
        else:
            hi = mid
        time.sleep(0.15)
    return hi


def grab(start, size):
    data = bytearray()
    off = start
    while off < size:
        n = min(CHUNK, size - off)
        b = rd(off, n)
        if not b:
            break
        data += b
        off += len(b)
        time.sleep(GAP)
    return bytes(data)


def main():
    args = sys.argv[1:]
    tail_n = 8000
    out = None
    if "--tail" in args:
        tail_n = int(args[args.index("--tail") + 1])
    if "--out" in args:
        out = args[args.index("--out") + 1]

    if not alive():
        print("rootd daemon is not alive (debug.y7sf.daemon empty) -- re-run the chain",
              file=sys.stderr)
        return 3

    size = probe_size()
    print("# %s size=%d" % (PATH, size), file=sys.stderr)
    if size == 0:
        print("empty pstore (nothing was recorded)", file=sys.stderr)
        return 2

    mode = "size" if "--size" in args else "tail"
    if mode == "size":
        print(size)
        return 0

    start = max(0, size - tail_n)
    data = grab(start, size)
    print("# got %d bytes from %d" % (len(data), start), file=sys.stderr)

    if out:
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        with open(out, "wb") as f:
            f.write(data)
        print("# wrote %s" % out, file=sys.stderr)
    else:
        txt = data.decode("utf-8", "replace")
        for line in txt.split("\n")[-60:]:
            print(line[:220])
    return 0


if __name__ == "__main__":
    sys.exit(main())
