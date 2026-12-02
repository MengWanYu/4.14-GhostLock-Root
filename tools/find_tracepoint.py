#!/usr/bin/env python3
"""find_tracepoint.py — locate struct tracepoint instances by name string.

Device has no data symbols in kallsyms, so `__tracepoint_sys_enter` (needed
by the KSU sys_enter tracepoint bridge) must be derived from the ELF:
  1. find the rodata address of the tracepoint name string, e.g. "sys_enter"
  2. struct tracepoint { .name } is an R_AARCH64_RELATIVE-relocated pointer
     to that string, so scanning .rela.dyn for the matching addend yields
     r_offset == &tracepoint + offsetof(tracepoint, name) == &tracepoint.

  python tools/find_tracepoint.py kernel/vmlinux_y7s_A11.elf sys_enter sys_exit
"""
import struct
import sys

M = 0xFFFFFFFFFFFFFFFF


def load(path):
    d = open(path, 'rb').read()
    shoff = struct.unpack_from('<Q', d, 0x28)[0]
    shent = struct.unpack_from('<H', d, 0x3a)[0]
    shnum = struct.unpack_from('<H', d, 0x3c)[0]
    shstr = struct.unpack_from('<H', d, 0x3e)[0]
    secs = [list(struct.unpack_from('<IIQQQQIIQQ', d, shoff + i * shent))
            for i in range(shnum)]
    base = secs[shstr][4]
    nm = lambda o: d[base + o:d.index(b'\0', base + o)].decode()
    rela = [s for s in secs if nm(s[0]) == '.rela.dyn'][0]
    lut = {}
    for j in range(rela[5] // 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', d, rela[4] + j * 24)
        if (r_info & 0xffffffff) == 1027:
            lut[r_off] = r_add & M
    return d, secs, nm, lut


def vaddr_to_off(d, secs, nm, addr):
    for s in secs:
        if s[1] & 0x2 and s[4] <= addr < s[4] + s[5]:
            return s[4] + (addr - s[5 + 0]) if False else s[5] + (addr - s[4])
    return None


def main():
    elf = sys.argv[1]
    d, secs, nm, lut = load(elf)
    # build address->file-offset map once (vaddr, off, size)
    rng = [(s[3], s[4], s[5]) for s in secs if s[2] & 0x2 and s[3] >= 0xffffff0000000000]
    def read(addr, n):
        for va, off, size in rng:
            if va <= addr < va + size:
                fo = off + (addr - va)
                return d[fo:fo + n]
        return None
    for name in sys.argv[2:]:
        needle = name.encode() + b'\0'
        hits = []
        # scan allocatable sections for the string
        for va, off, size in rng:
            fo0 = d.find(needle, off, off + size)
            while fo0 != -1:
                hits.append(va + (fo0 - off))
                fo0 = d.find(needle, fo0 + 1, off + size)
        print('string %-12r @ %s' % (name, ', '.join(hex(h) for h in hits) or 'NOT FOUND'))
        for h in hits:
            refs = [o for o, a in lut.items() if a == h]
            for r in refs:
                # dump 0x40 bytes around r to sanity-check the tracepoint struct
                blob = read(r, 0x28)
                ptrs = [hex(x) for x in struct.unpack('<5Q', blob or b'\0' * 40)]
                print('  rela addend match: ptr@%#x -> %s   struct[0..0x28]=%s' % (r, hex(h), ptrs))


if __name__ == '__main__':
    main()
