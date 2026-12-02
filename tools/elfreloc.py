#!/usr/bin/env python3
"""elfreloc.py — vmlinux image reader that applies .rela.dyn (R_AARCH64_RELATIVE).

The arm64 KASLR image stores every absolute pointer in .data as a zeroed slot
plus a RELATIVE relocation whose addend is the real value, so raw file bytes
lie. This module rebuilds the relocated image in memory.

usage:
  elfreloc.py <vmlinux.elf> dump <hexaddr> [len]
  elfreloc.py <vmlinux.elf> sym  <hexaddr>            # nearest symbol below
  elfreloc.py <vmlinux.elf> ctltable <hexaddr> [n]    # walk struct ctl_table
  elfreloc.py <vmlinux.elf> str <hexaddr>             # read C string
"""
import struct
import sys

R_AARCH64_RELATIVE = 1027


class Image:
    def __init__(self, path):
        self.path = path
        self.data = bytearray(open(path, "rb").read())
        self.segs = []          # (file_off, vaddr, filesz)
        self.syms = []          # (vaddr, name)
        d = self.data
        e_phoff, = struct.unpack_from("<Q", d, 0x20)
        e_phentsize, e_phnum = struct.unpack_from("<HH", d, 0x36)
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            typ, flags, poff, vaddr, paddr, filesz, memsz, align = struct.unpack_from("<IIQQQQQQ", d, off)
            if typ == 1 and filesz:
                self.segs.append((poff, vaddr, filesz))
        # section headers (for .rela.dyn and .symtab)
        e_shoff, = struct.unpack_from("<Q", d, 0x28)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x3A)
        hdrs = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            name, typ, flags, addr, offset, size, link, info, align, entsize = struct.unpack_from(
                "<IIQQQQIIQQ", d, off)
            hdrs.append((name, typ, addr, offset, size, link, entsize))
        stroff = hdrs[e_shstrndx][3]
        self.secs = {}
        for name, typ, addr, offset, size, link, entsize in hdrs:
            end = d.index(b"\0", stroff + name)
            nm = d[stroff + name:end].decode()
            self.secs[nm] = (addr, offset, size, link, entsize)
        self.reloc_count = self._apply_relocs()
        self._load_syms()

    # -- vaddr <-> file offset ------------------------------------------------
    def off(self, vaddr, n=1):
        for poff, va, sz in self.segs:
            if va <= vaddr and vaddr + n <= va + sz:
                return poff + (vaddr - va)
        raise KeyError(f"vaddr {vaddr:#x} not mapped")

    def _apply_relocs(self):
        n = 0
        name = ".rela.dyn"
        if name not in self.secs:
            return 0
        addr, offset, size, link, entsize = self.secs[name]
        entsize = entsize or 24
        for i in range(size // entsize):
            o = offset + i * entsize
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", self.data, o)
            if (r_info & 0xFFFFFFFF) != R_AARCH64_RELATIVE:
                continue
            try:
                fo = self.off(r_offset, 8)
            except KeyError:
                continue
            struct.pack_into("<Q", self.data, fo, r_addend & 0xFFFFFFFFFFFFFFFF)
            n += 1
        return n

    def _load_syms(self):
        if ".symtab" not in self.secs:
            return
        _, offset, size, link, entsize = self.secs[".symtab"]
        stroff = self.secs[".strtab"][1] if ".strtab" in self.secs else None
        if stroff is None:
            return
        entsize = entsize or 24
        for i in range(size // entsize):
            o = offset + i * entsize
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", self.data, o)
            end = self.data.index(b"\0", stroff + st_name)
            nm = self.data[stroff + st_name:end].decode()
            if nm and st_value:
                self.syms.append((st_value, nm))
        self.syms.sort()

    def sym(self, vaddr):
        lo, hi = 0, len(self.syms) - 1
        best = None
        while lo <= hi:
            mid = (lo + hi) // 2
            if self.syms[mid][0] <= vaddr:
                best = self.syms[mid]
                lo = mid + 1
            else:
                hi = mid - 1
        return best

    def read(self, vaddr, n):
        return bytes(self.data[self.off(vaddr, n):self.off(vaddr, n) + n])

    def u64(self, vaddr):
        return struct.unpack("<Q", self.read(vaddr, 8))[0]

    def u32(self, vaddr):
        return struct.unpack("<I", self.read(vaddr, 4))[0]

    def cstr(self, vaddr, cap=128):
        out = b""
        for i in range(cap):
            c = self.read(vaddr + i, 1)
            if c == b"\0":
                break
            out += c
        return out.decode("latin1")


def dump(img, vaddr, n):
    b = img.read(vaddr, n)
    for i in range(0, len(b), 16):
        chunk = b[i:i + 16]
        print(f"  +{i:#06x}  " + " ".join(f"{x:02x}" for x in chunk))


def ctlwalk(img, vaddr, n=200):
    print(f"ctl_table walk @ {vaddr:#x}")
    for i in range(n):
        e = vaddr + i * 0x40
        pn = img.u64(e)
        if pn == 0:
            break
        data = img.u64(e + 0x08)
        maxlen = img.u32(e + 0x10)
        mode = struct.unpack("<H", img.read(e + 0x14, 2))[0]
        child = img.u64(e + 0x18)
        handler = img.u64(e + 0x20)
        e1, e2 = img.u64(e + 0x30), img.u64(e + 0x38)
        hn = img.sym(handler)[1] if handler else "-"
        print(f"#{i:<3} {e:#x} {img.cstr(pn)!r:28s} data={data:#x} maxlen={maxlen}"
              f" mode=0{mode:o} child={child:#x} h={hn} e1={e1:#x} e2={e2:#x}")


def main():
    img = Image(sys.argv[1])
    cmd = sys.argv[2]
    if cmd == "dump":
        dump(img, int(sys.argv[3], 16), int(sys.argv[4], 16) if len(sys.argv) > 4 else 0x40)
    elif cmd == "sym":
        print(img.sym(int(sys.argv[3], 16)))
    elif cmd == "ctltable":
        ctlwalk(img, int(sys.argv[3], 16), int(sys.argv[4]) if len(sys.argv) > 4 else 200)
    elif cmd == "str":
        print(repr(img.cstr(int(sys.argv[3], 16))))
    print(f"[relocs applied: {img.reloc_count}, syms: {len(img.syms)}]", file=sys.stderr)


if __name__ == "__main__":
    main()
