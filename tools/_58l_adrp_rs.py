"""Offline ADRP+ADD/LDR scan for refs to 'rs,ret %d,%d us' family strings."""
import struct
from array import array

ELF = r"G:\Brands\vivo\X系列\x70-天玑1200\work\x70_vmlinux_sym.elf"
data = open(ELF, "rb").read()

e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
e_phnum = struct.unpack_from("<H", data, 0x38)[0]
loads = []
for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    p_type, p_flags = struct.unpack_from("<II", data, off)
    p_offset, p_vaddr, _, p_filesz, _ = struct.unpack_from("<QQQQQ", data, off + 8)
    if p_type == 1 and p_filesz:
        loads.append((p_vaddr, p_filesz, p_offset, p_flags))

def off2va(off):
    for vaddr, filesz, offset, _ in loads:
        if offset <= off < offset + filesz:
            return vaddr + off - offset
    return None

NEEDLES = [b"rs,ret %d,%d us", b"rr,ret %d,%d us", b"ss,ret %d,%d us", b"sr,ret %d,%d us"]
allhits = []
for NEEDLE in NEEDLES:
    S = set()
    idx = data.find(NEEDLE)
    while idx != -1:
        va = off2va(idx)
        if va is not None:
            S.add(va)
        idx = data.find(NEEDLE, idx + 1)
    if not S:
        print("no copies of %r" % NEEDLE); continue
    P = {s & ~0xFFF for s in S}
    hits = []
    for vaddr, filesz, offset, flags in loads:
        if not (flags & 1):
            continue
        seg = data[offset:offset + filesz]
        words = array("I", seg[: (len(seg) // 4) * 4])
        n = len(words)
        for i in range(n):
            w = words[i]
            if (w & 0x9F000000) != 0x90000000:
                continue
            pc = vaddr + i * 4
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            page = (pc & ~0xFFF) + (imm << 12)
            if page not in P:
                continue
            rd = w & 0x1F
            for j in range(i + 1, min(i + 17, n)):
                w2 = words[j]
                if (w2 & 0x9F000000) == 0x90000000 and (w2 & 0x1F) == rd:
                    break
                if (w2 & 0xFFC00000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd:
                    tgt = page + ((w2 >> 10) & 0xFFF)
                    if tgt in S:
                        hits.append((pc, vaddr + j * 4, tgt))
                    break
                if (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                    tgt = page + ((w2 >> 10) & 0xFFF) * 8
                    if tgt in S:
                        hits.append((pc, vaddr + j * 4, tgt))
                    break
    print("== %r : %d string copies, %d ADRP refs" % (NEEDLE, len(S), len(hits)))
    for pc, addpc, tgt in hits:
        print("   ADRP@%#x complete@%#x -> %s" % (pc, addpc, hex(tgt)))
    allhits.extend(hits)

# symbolize hit PCs
e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
e_shentsize = struct.unpack_from("<H", data, 0x3a)[0]
e_shnum = struct.unpack_from("<H", data, 0x3c)[0]
secs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
syms = []
for s in secs:
    if s[1] == 2:
        stroff = secs[s[6]][4]
        for j in range(s[5] // 24):
            off = s[4] + j * 24
            nm, info, other, shndx, val, sz = struct.unpack_from("<IBBHQQ", data, off)
            o = stroff + nm
            e = data.index(b"\0", o)
            name = data[o:e].decode(errors="replace")
            if (info & 0xf) == 2:
                syms.append((val, sz, name))
syms.sort()
print("\n---- symbolized refs ----")
seen_fn = set()
for pc, addpc, tgt in allhits:
    best = None
    for va, sz, nm in syms:
        if va <= pc < va + max(sz, 4):
            best = (va, sz, nm); break
    if best:
        print("ADRP@%#x in %s @%#x (size %#x) -> %s" % (pc, best[2], best[0], best[1], hex(tgt)))
        seen_fn.add(best[2])
    else:
        print("ADRP@%#x (no sym) -> %s" % (pc, hex(tgt)))
print("\nUNIQUE functions:", sorted(seen_fn))
