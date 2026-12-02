#!/usr/bin/env python3
"""Drive the y7s property-channel rootd (debug.y7s.*) from the PC.

The daemon lives in the u:r:init:s0 window opened by the G4 cred swap; it can
read things shell cannot (pstore, system_file, /proc of other domains) and can
kill/mount.  Command syntax:  cat <path> [off] [len] | ls <dir> | id |
kill <pid> | chmod <path> <mode> | insmod <path>

Usage:
  python tools/y7s_rootd.py run "id"
  python tools/y7s_rootd.py size /sys/fs/pstore/console-ramoops
  python tools/y7s_rootd.py tail /sys/fs/pstore/console-ramoops 3000
"""
import os
import subprocess
import sys
import time

PFX = os.environ.get('Y7S_PREFIX', 'debug.y7sf')   # device actually runs debug.y7sf.*

# Windows python resolves a bare 'bash' to the WSL stub, so point at Git Bash.
BASH = 'C:/Program Files/Git/usr/bin/bash.exe'
ADB = [BASH, 'scripts/devlock.sh', 'scripts/y7adb.sh']


def sh(cmd, timeout=40):
    p = subprocess.run(ADB + ['shell', cmd], capture_output=True, encoding='utf-8', errors='replace',
                       timeout=timeout)
    return p.stdout.replace('\r', '').strip()


def prop(name):
    return sh("getprop %s" % name)


_seq = [0]


def run(cmd, retries=None):
    if retries is None:
        retries = int(os.environ.get('Y7S_RETRIES', '25'))
    """Send one command, wait for the summary, return (rc, payload_bytes).

    The daemon drops a command identical to the previous one, so every send
    carries a unique trailing token (ignored by the parser)."""
    _seq[0] += 1
    cmd = '%s #%d' % (cmd, _seq[0])
    sh("setprop %s.meta -; setprop %s.cmd '%s'" % (PFX, PFX, cmd))
    # The daemon resets .cmd to "-" once it has executed a command, which is a
    # stronger completion signal than the summary property under load.
    for _ in range(retries):
        time.sleep(0.3)
        if prop(PFX + '.cmd') == '-':
            break
    meta = '-'
    for _ in range(retries):
        time.sleep(0.35)
        meta = prop(PFX + '.meta')
        if meta not in ('-', '', '9 0 0'):
            break
    parts = meta.split()
    if len(parts) != 3:
        raise RuntimeError('bad meta %r for %r' % (meta, cmd))
    rc, n, nch = (int(x) for x in parts)
    if nch == 0:
        return rc, b''
    out = bytearray()
    names = ' '.join(PFX + '.o%03d' % i for i in range(nch))
    # one adb round trip for all chunks
    line = sh('; '.join('getprop ' + x for x in names.split()))
    for hx in line.split('\n'):
        hx = hx.strip()
        if hx:
            out += bytes.fromhex(hx)
    return rc, bytes(out[:n])


def probe_size(path, hi=1 << 20):
    """Binary-search the file length with 1-byte reads (rootd has no stat())."""
    if run('cat %s 0 1' % path)[1] == b'':
        return 0
    lo = 0
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if run('cat %s %d 1' % (path, mid))[1]:
            lo = mid
        else:
            hi = mid
    return hi


def tail(path, n, chunk=800, size=None):
    if size is None:
        size = probe_size(path)
    start = max(0, size - n)
    data = bytearray()
    off = start
    while off < size:
        rc, b = run('cat %s %d %d' % (path, off, min(chunk, size - off)))
        if rc != 0:
            raise RuntimeError('read at %d rc=%d' % (off, rc))
        data += b
        off += len(b)
        if not b:
            break
    return size, bytes(data)


def push_blob(local, remote, chunk=880):
    data = open(local, 'rb').read()
    off = 0
    while off < len(data):
        blk = data[off:off + chunk]
        props = []
        for i in range(0, len(blk), 44):
            props.append('%s.h%02d %s' % (PFX, i // 44, blk[i:i + 44].hex()))
        sh('; '.join('setprop ' + p for p in props))
        nch = (len(blk) + 43) // 44
        rc, b = run('writehex %s %d %d' % (remote, off, nch))
        sys.stderr.write(' %6d/%d rc=%d ' % (off + len(blk), len(data), rc))
        if rc:
            sys.stderr.write(' fail at %d: %r ' % (off, b))
            return rc
        off += len(blk)
    sys.stderr.write(' done' + chr(10))
    return 0


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    op, args = sys.argv[1], sys.argv[2:]
    if op == 'run':
        rc, b = run(args[0])
        sys.stderr.write('rc=%d bytes=%d\n' % (rc, len(b)))
        sys.stdout.write(b.decode('utf-8', 'replace'))
    elif op == 'push':
        return push_blob(args[0], args[1])
    elif op == 'size':
        print(probe_size(args[0]))
    elif op == 'tail':
        size, b = tail(args[0], int(args[1]) if len(args) > 1 else 3000,
                       int(args[2]) if len(args) > 2 else None)
        sys.stderr.write('size=%d tail=%d\n' % (size, len(b)))
        sys.stdout.write(b.decode('utf-8', 'replace'))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
