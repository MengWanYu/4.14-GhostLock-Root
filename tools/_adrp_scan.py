"""Offline ADRP+ADD/LDR scan of x70_vmlinux_sym.elf (fixed version).

Finds code refs to ALL copies of the lock strings (substring-address set,
register-aware pairing, 16-insn window) + literal-pool pointers.
"""
import struct
from array import array

ELF = r"G:\Brands\vivo\X系列\x70-天玑1200\work\x70_vmlinux_sym.elf"
NEEDLE = b"Locking boot partition ro"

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

# 1) all substring copies -> vaddr set
S = set()
idx = data.find(NEEDLE)
while idx != -1:
    va = off2va(idx)
    if va is not None:
        S.add(va)
    idx = data.find(NEEDLE, idx + 1)
print("substring copies:", [hex(s) for s in sorted(S)])
P = {s & ~0xFFF for s in S}

# 2) ADRP scan over exec PT_LOADs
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
                break  # rd redefined by another ADRP
            if (w2 & 0xFFC00000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd:
                tgt = page + ((w2 >> 10) & 0xFFF)
                if tgt in S:
                    hits.append((pc, vaddr + j * 4, tgt, "ADRP+ADD"))
                break
            if (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                tgt = page + ((w2 >> 10) & 0xFFF) * 8
                if tgt in S:
                    hits.append((pc, vaddr + j * 4, tgt, "ADRP+LDR"))
                break

print(f"\nADRP hits: {len(hits)}")
for pc, addpc, tgt, kind in hits:
    print(f"  {kind}  ADRP@{pc:#x} complete@{addpc:#x} -> {tgt:#x}")

# 3) literal-pool / data pointers
print("\npointer refs:")
for s in sorted(S):
    pat = struct.pack("<Q", s)
    idx = data.find(pat)
    while idx != -1:
        va = off2va(idx)
        if va is not None:
            print(f"  *({va:#x}) -> {s:#x}")
        idx = data.find(pat, idx + 1)
