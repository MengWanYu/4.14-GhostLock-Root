#!/usr/bin/env python3
"""Inspect/patch a kernel module's ELF for this vendor kernel.

Two problems this solves:

1. `__versions` CRCs.  The kernel is built with CONFIG_MODVERSIONS=y but
   CONFIG_MODULE_FORCE_LOAD=n.  A module whose __versions entry for a symbol
   carries a CRC from a different build is rejected with ENOEXEC, and dropping
   the section entirely hits try_to_force_load() -> -ENOEXEC.  check_version()
   only fails when it finds an entry with the *same name*; a symbol with no
   matching entry just warns.  `--junk` renames every entry so lookups miss.

2. `struct module` layout.  Disassembling the device kernel shows
   do_init_module() reading `mod->init` at offset 0x160, while the donor tree's
   struct puts it at 0x150, so the kernel calls whatever sits at 0x160 and the
   load panics.  `--shift` moves that pointer (and its relocation) to the
   vendor's offset.

Usage:
    python tools/modpatch.py --list  <mod.ko>
    python tools/modpatch.py --junk  <in.ko> <out.ko>
    python tools/modpatch.py --shift <in.ko> <out.ko> <old_off> <new_off>
"""
import struct
import sys

ZERO8 = bytes(8)


def sections(data):
    if data[:4] != b'\x7fELF' or data[4] != 2:
        raise SystemExit('not a 64-bit ELF')
    e_shoff = struct.unpack_from('<Q', data, 0x28)[0]
    e_shentsize = struct.unpack_from('<H', data, 0x3a)[0]
    e_shnum = struct.unpack_from('<H', data, 0x3c)[0]
    e_shstrndx = struct.unpack_from('<H', data, 0x3e)[0]
    raw = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        (name, stype, flags, addr, offset, size, link, info, align,
         entsize) = struct.unpack_from('<IIQQQQIIQQ', data, off)
        raw.append(dict(idx=i, name_off=name, type=stype, offset=offset,
                        size=size, link=link, info=info, entsize=entsize))
    strtab = raw[e_shstrndx]['offset']

    def nm(o):
        end = data.index(ZERO8[:1], strtab + o)
        return data[strtab + o:end].decode()

    for s in raw:
        s['name'] = nm(s['name_off'])
    return raw


def show(path):
    data = open(path, 'rb').read()
    for s in sections(data):
        if s['name'] in ('__versions', 'vermagic',
                         '.gnu.linkonce.this_module'):
            print('%-26s off=%#x size=%d' % (s['name'], s['offset'], s['size']))
            if s['name'] == '__versions':
                # struct modversion_info { unsigned long crc; char name[56]; }
                for i in range(s['size'] // 64):
                    off = s['offset'] + i * 64
                    crc = struct.unpack_from('<Q', data, off)[0]
                    nm = data[off + 8:off + 64].split(ZERO8[:1])[0]
                    print('  crc=%#018x %s' % (crc, nm.decode('utf-8', 'replace')))


def junk(src, dst):
    data = bytearray(open(src, 'rb').read())
    done = 0
    for s in sections(bytes(data)):
        if s['name'] != '__versions':
            continue
        for i in range(s['size'] // 64):
            off = s['offset'] + i * 64
            nm = bytes(data[off + 8:off + 64]).split(ZERO8[:1])[0]
            if not nm:
                continue
            data[off + 8] = ord('X')       # keep the section non-empty
            done += 1
    if not done:
        raise SystemExit('no __versions entries found in %s' % src)
    open(dst, 'wb').write(bytes(data))
    print('junked %d version entries -> %s' % (done, dst))


def shift(src, dst, old, new):
    """Move one pointer field (and its relocation) inside __this_module."""
    data = bytearray(open(src, 'rb').read())
    secs = sections(bytes(data))
    tgt = None
    for s in secs:
        if s['name'] == '.gnu.linkonce.this_module':
            tgt = s
    if tgt is None:
        raise SystemExit('no .gnu.linkonce.this_module in %s' % src)
    if old + 8 > tgt['size'] or new + 8 > tgt['size']:
        raise SystemExit('offset outside section (size %#x)' % tgt['size'])
    val = bytes(data[tgt['offset'] + old:tgt['offset'] + old + 8])
    data[tgt['offset'] + new:tgt['offset'] + new + 8] = val
    data[tgt['offset'] + old:tgt['offset'] + old + 8] = ZERO8
    moved = 0
    for s in secs:
        if s['type'] != 4 or s['info'] != tgt['idx']:    # SHT_RELA -> our sec
            continue
        for j in range(s['size'] // 24):
            off = s['offset'] + j * 24
            r_off = struct.unpack_from('<Q', data, off)[0]
            if r_off == old:
                struct.pack_into('<Q', data, off, new)
                moved += 1
    open(dst, 'wb').write(bytes(data))
    print('moved field %#x -> %#x (%d reloc) -> %s' % (old, new, moved, dst))


def main():
    if len(sys.argv) >= 6 and sys.argv[1] == '--shift':
        shift(sys.argv[2], sys.argv[3], int(sys.argv[4], 0),
              int(sys.argv[5], 0))
        return 0
    if len(sys.argv) >= 3 and sys.argv[1] == '--list':
        show(sys.argv[2])
        return 0
    if len(sys.argv) >= 4 and sys.argv[1] == '--junk':
        junk(sys.argv[2], sys.argv[3])
        return 0
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main())
