#!/usr/bin/env python3
"""adrp_refs.py — recover data-symbol addresses from code references.

The y7s vmlinux carries a symbol table with FUNCTIONS ONLY (57,518 entries,
no data symbols), so every global we want to poke has to be located through the
code that references it.  arm64 materialises a global as

    adrp xN, page            ; page of the target, 4 KiB granular
    add  xN, xN, #off        ; (or ldr/str directly off the adrp page)

so disassembling a function that touches the global gives its address.

usage: adrp_refs.py <vmlinux> <function> [<function> ...]
"""
import re
import subprocess
import sys

OBJDUMP = ("G:/ndk/android-ndk-r27c/toolchains/llvm/prebuilt/windows-x86_64/"
           "bin/llvm-objdump.exe")

SECTIONS = [  # (start, end, name) for the y7s image
    (0xffffff8008080000, 0xffffff8009972f58, ".kernel(text+rodata)"),
    (0xffffff8009dd2318, 0xffffff800a073000, ".kernel2"),
    (0xffffff800a073000, 0xffffff800b073000, ".bss"),
]


def load_symbols(path):
    syms = []
    with open(path, "r", errors="replace") as f:
        for line in f:
            p = line.split()
            if len(p) == 2:
                try:
                    syms.append((int(p[0], 16), p[1]))
                except ValueError:
                    pass
    syms.sort()
    return syms


def sect_of(addr):
    for s, e, n in SECTIONS:
        if s <= addr < e:
            return n
    return "?"


def refs_for(syms, fn):
    addrs = [a for a, n in syms if n == fn]
    if not addrs:
        print(f"{fn}: NOT A SYMBOL")
        return
    start = addrs[0]
    nxt = [a for a, _ in syms if a > start]
    end = nxt[0] if nxt else start + 0x400
    out = subprocess.run([OBJDUMP, "-d", f"--start-address={start}",
                          f"--stop-address={end}", VMLINUX],
                         capture_output=True, text=True).stdout

    adrp = {}
    found = {}
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+[0-9a-f]+\s+(\S+)\s+(.*)", line)
        if not m:
            continue
        ip, op, args = int(m.group(1), 16), m.group(2), m.group(3)
        if op == "adrp":
            r = re.match(r"(x\d+), (0x[0-9a-f]+)", args)
            if r:
                adrp[r.group(1)] = int(r.group(2), 16)
            continue
        # any "[xN, #imm]" (or "[xN]") whose base register holds an adrp page
        for m2 in re.finditer(r"\[(x\d+)(?:, #(0x[0-9a-f]+))?\]", args):
            base_reg, imm_s = m2.group(1), m2.group(2)
            if base_reg not in adrp:
                continue
            imm = int(imm_s, 16) if imm_s else 0
            if imm >= 0x8000000000000000:      # negative 64-bit wrap
                imm -= 1 << 64
            tgt = adrp[base_reg] + imm
            if sect_of(tgt) != "?":
                found.setdefault(tgt, []).append((ip, op))
    print(f"== {fn} @ {start:#x} (size {end - start:#x})")
    for tgt in sorted(found):
        users = found[tgt]
        print(f"   {tgt:#014x}  {sect_of(tgt):22s} "
              f"refs={len(users)} first@{users[0][0]:#x} ({users[0][1]})")


if __name__ == "__main__":
    VMLINUX = sys.argv[1]          # basename only: run inside the kernel dir
    syms = load_symbols(VMLINUX.replace(".elf", ".sym"))
    for f in sys.argv[2:]:
        refs_for(syms, f)
