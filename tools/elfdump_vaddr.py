#!/usr/bin/env python3
"""elfdump_vaddr.py — read bytes out of the y7s vmlinux by virtual address.

The image's section table gives vaddr/file-offset pairs, which is all we need to
check the initial contents of a global we located through a code reference.

usage: elfdump_vaddr.py <vmlinux.elf> <hexaddr> [len]
"""
import struct
import sys


def sections(path):
    d = open(path, "rb").read()
    e_shoff, = struct.unpack_from("<Q", d, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x3A)
    hdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size = struct.unpack_from("<IIQQQQ", d, off)
        hdrs.append((name, typ, addr, offset, size))
    strtab_addr, strtab_off, _ = hdrs[e_shstrndx][2], hdrs[e_shstrndx][3], 0
    out = []
    for name, typ, addr, offset, size in hdrs:
        end = d.index(b"\0", strtab_off + name)
        nm = d[strtab_off + name:end].decode()
        out.append((nm, addr, offset, size))
    return d, out


def main():
    path, want = sys.argv[1], int(sys.argv[2], 16)
    n = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0x20
    d, secs = sections(path)
    for nm, addr, offset, size in secs:
        if addr <= want < addr + size and size:
            fo = offset + (want - addr)
            chunk = d[fo:fo + n]
            print(f"section {nm}  vaddr {want:#x}  file_off {fo:#x}")
            for i in range(0, len(chunk), 16):
                row = chunk[i:i + 16]
                print(f"  {want + i:#014x}  "
                      + " ".join(f"{b:02x}" for b in row)
                      + "  " + "".join(chr(b) if 32 <= b < 127 else "." for b in row))
            vals = struct.unpack_from("<QQ", chunk + b"\0" * 16)
            print(f"  as u64[2]: {vals[0]:#x} {vals[1]:#x}")
            return
    print("address not in any section")


if __name__ == "__main__":
    main()
