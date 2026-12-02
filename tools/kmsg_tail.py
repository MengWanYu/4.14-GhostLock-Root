#!/usr/bin/env python3
"""Dump the tail of the kernel log through the root daemon's `dmesg` command.

The daemon's `dmesg <off> <len>` slices klogctl(READ_ALL) output but does not
report the total length, so we binary-search it first (each probe is one
property round trip, ~0.5 s) and then pull the last N bytes.

Usage:  Y7S_PREFIX=debug.y7s6 python tools/kmsg_tail.py [nbytes] [grep]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import y7s_rootd as R  # noqa: E402


def total_len(hi=1 << 22):
    lo = 0
    while lo < hi:
        mid = (lo + hi + 1) // 2
        rc, b = R.run('dmesg %d 1' % mid)
        if rc == 0 and len(b) == 1:
            lo = mid
        else:
            hi = mid - 1
    return lo


def main():
    want = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    pat = sys.argv[2] if len(sys.argv) > 2 else None
    n = total_len()
    sys.stderr.write('klog len=%d\n' % n)
    off = max(0, n - want)
    rc, b = R.run('dmesg %d %d' % (off, min(want, 1024)))
    if rc:
        sys.stderr.write('rc=%d\n' % rc)
        return 1
    # the daemon publishes at most ~880 B per call
    out = bytearray()
    while off < n and len(out) < want:
        rc, b = R.run('dmesg %d %d' % (off, min(800, 1024)))
        if rc or not b:
            break
        out += b
        off += len(b)
    text = bytes(out).decode('utf-8', 'replace')
    for line in text.splitlines():
        if pat is None or pat in line:
            sys.stdout.write(line + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
