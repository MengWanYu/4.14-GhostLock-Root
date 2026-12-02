import struct
import sys

SHN_ABS = 0xFFF1


def elf_sections(d):
    e_shoff, = struct.unpack_from("<Q", d, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x3A)
    out = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        f = struct.unpack_from("<IIQQQQIIQQ", d, o)
        out.append(f)
    shoff = e_shoff + e_shstrndx * e_shentsize
    stroff = struct.unpack_from("<IIQQQQ", d, shoff)[4]
    secs = {}
    for name, typ, flags, addr, offset, size, link, info, align, entsize in out:
        end = d.index(b"\0", stroff + name)
        nm = d[stroff + name:end].decode(errors="replace")
        if size:
            secs[nm] = (typ, addr, offset, size, link, entsize)
    return secs


def parse_symtab(d):
    secs = elf_sections(d)
    sym_off = sym_sz = None
    link = None
    for nm, (typ, addr, offset, size, lk, entsize) in secs.items():
        if typ == 2:
            sym_off, sym_sz, link = offset, size, lk
            break
    if sym_off is None:
        sys.exit("FATAL: no .symtab")
    e_shoff, = struct.unpack_from("<Q", d, 0x28)
    e_shentsize, = struct.unpack_from("<H", d, 0x3A)
    o = e_shoff + link * e_shentsize
    str_off = struct.unpack_from("<IIQQQ", d, o)[4]
    ents = []
    for j in range(sym_sz // 24):
        eo = sym_off + j * 24
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", d, eo)
        e = d.index(b"\0", str_off + st_name)
        nm = d[str_off + st_name:e].decode(errors="replace")
        ents.append((nm, eo, st_shndx, st_value, st_size))
    return ents


def main():
    args = sys.argv[1:]
    if len(args) < 4:
        print("usage: patch_sym.py <in.ko> <out.ko> <symbol> <addr_hex> [slide_hex]")
        return 2
    inp, outp, name, addr = args[0], args[1], args[2], int(args[3], 16)
    slide = int(args[4], 16) if len(args) > 4 else 0
    d = bytearray(open(inp, "rb").read())
    if bytes(d[:4]) != b"\x7fELF":
        sys.exit("FATAL: not ELF")
    ents = parse_symtab(bytes(d))
    hits = [e for e in ents if e[0] == name]
    if not hits:
        print("FATAL: symbol %r not in symtab" % name)
        return 1
    patched = 0
    for nm, eo, shndx, value, size in hits:
        struct.pack_into("<H", d, eo + 6, SHN_ABS)
        struct.pack_into("<Q", d, eo + 8, addr + slide)
        patched += 1
        print("  %s @symtab+%#x -> ABS %#x" % (nm, eo, addr + slide))
    open(outp, "wb").write(bytes(d))
    print("wrote %s (%d bytes, %d entries patched)" % (outp, len(d), patched))
    return 0


if __name__ == "__main__":
    sys.exit(main())
