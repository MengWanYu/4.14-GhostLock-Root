#!/usr/bin/env python3
"""ksymscan.py - locate a sysctl variable address inside the device vmlinux.

Finds the string `<name>\0` in .rodata, then scans every PT_LOAD for an 8-byte
pointer to it.  Such a pointer is the `procname` field of a `struct ctl_table`
(arm64 4.14):

    offset 0  : const char *procname
    offset 8  : void       *data      <-- address of the variable itself
    offset 16 : int         maxlen
    offset 20 : umode_t     mode
    ...

Usage:
  python tools/ksymscan.py panic_on_oops
  python tools/ksymscan.py --name-only panic_on_oops
"""
import struct
import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ELF = os.path.join(ROOT, "kernel", "vmlinux_y7s_A11.elf")

LO, HI = 0xffffff8008000000, 0xffffff8010000000


def load_segments():
    from elftools.elf.elffile import ELFFile
    segs = []
    with open(ELF, "rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            segs.append((seg["p_vaddr"], seg["p_filesz"], seg["p_offset"]))
    return segs


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    name_only = False
    if args[0] == "--name-only":
        name_only = True
        args = args[1:]
    name = args[0]
    needle = name.encode() + b"\x00"
    segs = load_segments()

    with open(ELF, "rb") as f:
        blob = f.read()

    # 1) find the string
    str_addrs = []
    for va, sz, off in segs:
        start = off
        end = off + sz
        pos = start
        while True:
            p = blob.find(needle, pos, end)
            if p < 0:
                break
            # must be a clean C string start: previous byte is NUL or it is
            # the first byte of the segment
            if p == start or blob[p - 1] == 0:
                str_addrs.append(va + (p - off))
            pos = p + 1
    if not str_addrs:
        print("string %r not found" % name)
        return 1
    print("# string %r at %s" % (name, ", ".join("%#x" % a for a in str_addrs[:6])))

    if name_only:
        return 0

    for saddr in str_addrs:
        pat = struct.pack("<Q", saddr)
        for va, sz, off in segs:
            pos = off
            end = off + sz
            while True:
                p = blob.find(pat, pos, end)
                if p < 0:
                    break
                hit = va + (p - off)
                # read the `data` field
                doff = off + (p - off) + 8
                if doff + 8 > len(blob):
                    pos = p + 1
                    continue
                data = struct.unpack("<Q", blob[doff:doff + 8])[0]
                maxlen, mode = struct.unpack("<IH", blob[doff + 8:doff + 14]) if doff + 14 <= len(blob) else (0, 0)
                good = LO <= data < HI
                print("ctl_table @ %#x  data=%#x%s  maxlen=%d mode=%#o  %s"
                      % (hit, data, "" if good else "(!! out of range)", maxlen, mode,
                         "<== candidate" if good else ""))
                pos = p + 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
