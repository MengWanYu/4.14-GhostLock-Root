#!/usr/bin/env python3
"""und_abs.py — UND->SHN_ABS pre-solidification surgery on kernelsu-y7s.ko.

Method (PD2157 docs/03-ko-relocation.md, verified): the 4.14 module loader's
simplify_symbols() treats SHN_ABS symtab entries as already-done and skips
resolve_symbol()/find_symbol entirely -> no kernel-export lookup, no CRC check.
We rewrite ONLY the 19 donor-unexported UND entries; the other 136 UNDs stay
undefined and are resolved natively by the loader against the vendor export
tables (their CRC mismatch risk was already removed by the modpatch junk-name
rename of the __versions entries).

Per entry: st_shndx: 0 (SHN_UNDEF) -> 0xFFF1 (SHN_ABS)  [+6, 2 bytes]
           st_value: 0 -> runtime address + slide       [+8, 8 bytes]
Everything else in the file is byte-identical (in-place 10-byte patches).

The 19 addresses (device-runtime coordinate space, slide=0; verified to be the
same space as the GhostLock chain constants and vendor RELA addends):
  16 from the vendor ELF full symtab (56,474 syms; dumps/und_resolved_136.json),
  3 RE-confirmed on 20261128 (see notes/HANDOVER-20261128-P2.md):
    init_mm        0xffffff8009e73fc8  (RELA pattern alignment, 11 features)
    tasklist_lock  0xffffff8009de5040  (39/47 donor anchors)
    __set_fixmap   0xffffff80080a4758  (IDA shape: BUG_ON(0x5C9)/bm_pte/TLBI)

usage:
  python tools/und_abs.py --out build/ksu-src/kernelsu-y7s-abs.ko
  python tools/und_abs.py --in X.ko --out Y.ko --slide 0 --dry-run
  python tools/und_abs.py --verify build/ksu-src/kernelsu-y7s-abs.ko
"""
import struct, sys, argparse

SYM19 = {
    "__flush_dcache_area":   0xffffff80080a3f00,
    "alloc_uid":            0xffffff80080c5298,
    "change_pid":           0xffffff80080deb9c,
    "ext4_unregister_sysfs":0xffffff800839b618,
    "find_task_by_vpid":    0xffffff80080ded68,
    "free_uid":             0xffffff80080c5208,
    "fsnotify_add_mark":    0xffffff80082ea0cc,
    "fsnotify_alloc_group": 0xffffff80082e9458,
    "fsnotify_destroy_mark":0xffffff80082e9c14,
    "fsnotify_init_mark":   0xffffff80082ea5f4,
    "fsnotify_put_group":   0xffffff80082e93ec,
    "fsnotify_put_mark":    0xffffff80082e9650,
    "get_task_cred":        0xffffff80080e3f88,
    "init_mm":              0xffffff8009e73fc8,
    "kallsyms_lookup":      0xffffff8008199334,
    "strncpy_from_unsafe":  0xffffff80082215e4,
    "task_work_add":        0xffffff80080df454,
    "tasklist_lock":        0xffffff8009de5040,
    "__set_fixmap":         0xffffff80080a4758,
}

SHN_UNDEF, SHN_ABS = 0, 0xFFF1

def elf_sections(d):
    e_shoff, = struct.unpack_from("<Q", d, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x3A)
    out = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size, link, info, align, entsize = \
            struct.unpack_from("<IIQQQQIIQQ", d, o)
        out.append((name, typ, addr, offset, size, link, entsize))
    shoff = e_shoff + e_shstrndx * e_shentsize
    _, _, _, _, stroff, strsize = struct.unpack_from("<IIQQQQ", d, shoff)[:6]
    secs = {}
    for name, typ, addr, offset, size, link, entsize in out:
        end = d.index(b"\0", stroff + name)
        nm = d[stroff + name:end].decode(errors="replace")
        if size:
            secs[nm] = (typ, addr, offset, size, link, entsize)
    return secs

def parse_symtab(d):
    """returns (symtab_off, symtab_size, [(sym_name, entry_off), ...]) for all entries."""
    secs = elf_sections(d)
    sym_off = sym_sz = str_off = None
    for nm, (typ, addr, offset, size, link, entsize) in secs.items():
        if typ == 2:  # SHT_SYMTAB
            sym_off, sym_sz = offset, size
            # linked strtab section
            e_shoff, = struct.unpack_from("<Q", d, 0x28)
            e_shentsize, e_shnum = struct.unpack_from("<HH", d, 0x3A)
            o = e_shoff + link * e_shentsize
            _, _, _, _, str_off = struct.unpack_from("<IIQQQ", d, o)[:5]
            break
    if sym_off is None:
        sys.exit("FATAL: no .symtab found")
    n = sym_sz // 24
    ents = []
    for j in range(n):
        eo = sym_off + j * 24
        st_name, st_info, st_other, st_shndx, st_value, st_size = \
            struct.unpack_from("<IBBHQQ", d, eo)
        e = d.index(b"\0", str_off + st_name)
        nm = d[str_off + st_name:e].decode(errors="replace")
        ents.append((nm, eo, st_shndx, st_value, st_size, st_info))
    return sym_off, sym_sz, str_off, ents

def do_surgery(in_path, out_path, slide, dry_run):
    d = bytearray(open(in_path, "rb").read())
    ident = bytes(d[:4])
    if ident != b"\x7fELF" or d[4] != 2 or d[5] != 1:
        sys.exit("FATAL: not an ELF64 little-endian file")
    etype, = struct.unpack_from("<H", d, 0x10)
    if etype != 1:
        sys.exit("FATAL: not ET_REL (etype=%d)" % etype)
    sym_off, sym_sz, str_off, ents = parse_symtab(bytes(d))
    planned = []
    by_name = {}
    for nm, eo, shndx, val, size, info in ents:
        by_name.setdefault(nm, []).append((eo, shndx, val, size, info))
    for name, addr in sorted(SYM19.items()):
        if name not in by_name:
            # y7s-adapt P75: a SYM19 entry with no symtab occurrence simply
            # means the module no longer references that kernel symbol (the
            # P75 tp_marker neutering dropped find_task_by_vpid's last
            # caller, so the linker never emitted the UND). Nothing to
            # patch - skip with a notice instead of failing the bake.
            print("  [skip] %s: not in symtab (no longer referenced)" % name)
            continue
        hit = False
        for eo, shndx, val, size, info in by_name[name]:
            if shndx == SHN_UNDEF:
                planned.append((name, eo, addr + slide))
                hit = True
        if not hit:
            defined = [(hex(x[2]), hex(x[1])) for x in by_name[name] if x[1] != SHN_UNDEF]
            sys.exit("FATAL: %s has no UND entry (entries: %s)" % (name, by_name[name]))
    # apply
    patched_bytes = 0
    if not dry_run:
        for name, eo, addr in planned:
            struct.pack_into("<H", d, eo + 6, SHN_ABS)
            struct.pack_into("<Q", d, eo + 8, addr)
            patched_bytes += 10
    print("planned patches: %d (unique names: %d/%d)" % (len(planned), len(SYM19), len(SYM19)))
    for name, eo, addr in planned:
        print("  %-24s @symtab+0x%05x -> ABS 0x%016x" % (name, eo - sym_off, addr))
    if dry_run:
        print("dry-run: no write")
        return
    open(out_path, "wb").write(bytes(d))
    print("wrote %s (%d bytes, %d bytes patched, size unchanged: %s)" %
          (out_path, len(d), patched_bytes, len(d) == len(open(in_path,'rb').read())))

def verify(path, slide=0):
    d = open(path, "rb").read()
    sym_off, sym_sz, str_off, ents = parse_symtab(d)
    ok = 0
    left = []
    for name, addr in sorted(SYM19.items()):
        for nm, eo, shndx, val, size, info in ents:
            if nm == name:
                if shndx == SHN_ABS and val == addr + slide:
                    ok += 1
                elif shndx == SHN_UNDEF:
                    left.append(name)
                else:
                    print("  !! %s unexpected shndx=0x%x val=0x%x" % (name, shndx, val))
    total_und = sum(1 for nm, eo, shndx, val, size, info in ents if shndx == SHN_UNDEF and nm)
    print("verify %s: ABS-ok=%d/19, UND-among-19-left=%d, total UND left=%d (expected 136)" %
          (path, ok, len(left), total_und))
    if left:
        print("  UND still: %s" % left)
    if ok != 19 or left:
        sys.exit("VERIFY FAILED")
    print("VERIFY PASS: all 19 pre-solidified; other UNDs left native for loader")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", default="build/ksu-src/kernelsu-y7s.ko")
    ap.add_argument("--out", dest="outp", default="build/ksu-src/kernelsu-y7s-abs.ko")
    ap.add_argument("--slide", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--verify", metavar="KO", help="verify an already-surgered .ko")
    a = ap.parse_args()
    if a.verify:
        verify(a.verify, a.slide)
    else:
        do_surgery(a.inp, a.outp, a.slide, a.dry_run)
