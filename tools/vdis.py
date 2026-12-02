#!/usr/bin/env python3
"""vdis.py - disassemble a kernel symbol from the device vmlinux.

Usage:
  python tools/vdis.py <symbol> [count]
  python tools/vdis.py --addr 0xffffff800886bf60 [count]
  python tools/vdis.py --find <substring> [count]

Reads kernel/vmlinux_y7s_A11.elf + kernel/vmlinux_y7s_A11.sym (device kernel,
4.14.186-g42c8c426e-dirty, MT6768 / MT6768V).
"""
import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ELF = os.path.join(ROOT, "kernel", "vmlinux_y7s_A11.elf")
SYM = os.path.join(ROOT, "kernel", "vmlinux_y7s_A11.sym")


def load_syms():
    out = []
    with open(SYM, "r", errors="replace") as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2:
                try:
                    out.append((int(parts[0], 16), "", parts[1]))
                except ValueError:
                    pass
            elif len(parts) >= 3:
                try:
                    out.append((int(parts[0], 16), parts[1], parts[2]))
                except ValueError:
                    pass
    return out


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    count = 48
    if args[-1].isdigit():
        count = int(args[-1])
        args = args[:-1]
    mode = "sym"
    target = args[0]
    if target == "--addr":
        mode = "addr"
        target = args[1]
    elif target == "--find":
        mode = "find"
        target = args[1]

    syms = load_syms()
    by_addr = sorted(syms)
    if mode == "addr":
        addr = int(target, 16)
        name = "?"
        for a, t, n in by_addr:
            if a <= addr:
                name = n
            else:
                break
        print("# %#x -> nearest symbol %s" % (addr, name))
    elif mode == "find":
        hits = [(a, t, n) for a, t, n in syms if target in n]
        for a, t, n in hits[:40]:
            print("%#x %s %s" % (a, t, n))
        print("# %d hit(s)" % len(hits))
        return 0
    else:
        hits = [(a, t, n) for a, t, n in syms if n == target]
        if not hits:
            hits = [(a, t, n) for a, t, n in syms if target in n]
        if not hits:
            print("symbol %r not found" % target)
            return 1
        addr, _, name = hits[0]
        print("# %s @ %#x (type %s)" % (name, addr, hits[0][1]))
        # next symbol for size hint
        for a, t, n in by_addr:
            if a > addr:
                print("# next symbol %s @ %#x (span %#x)" % (n, a, a - addr))
                break

    from elftools.elf.elffile import ELFFile
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

    with open(ELF, "rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            va = seg["p_vaddr"]
            sz = seg["p_filesz"]
            if va <= addr < va + sz:
                off = seg["p_offset"] + (addr - va)
                f.seek(off)
                code = f.read(count * 4)
                md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
                md.detail = False
                base = addr
                for insn in md.disasm(code, base):
                    raw = insn.bytes.hex()
                    print("%#x  %-8s  %-8s %s" % (insn.address, raw, insn.mnemonic, insn.op_str))
                    if insn.mnemonic in ("ret", "brk") and count > 40:
                        pass
                return 0
        print("address %#x not in any PT_LOAD" % addr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
