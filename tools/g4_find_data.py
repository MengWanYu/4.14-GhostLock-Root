#!/usr/bin/env python3
"""g4_find_data.py — locate the .data globals G4 needs, by content.

  1. strings "hostname" / "pid_max" in .rodata -> find the ctl_table entry in
     .data whose .procname points at them (kern_table[] is referenced live by
     /proc/sys, not copied: fs/proc/proc_sysctl.c init_header()).
  2. init_cred by its distinctive byte image (usage=4, all-zero ids,
     cap_permitted/effective/bset = CAP_FULL_SET).
  3. sanity dumps of selinux_state / kptr_restrict so the rb_erase walk
     constraints can be checked offline.

usage: g4_find_data.py <vmlinux.elf>
"""
import struct
import sys


def load(path):
    d = open(path, "rb").read()
    e_shoff, = struct.unpack_from("<Q", d, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x3A)
    hdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size = struct.unpack_from("<IIQQQQ", d, off)
        hdrs.append((name, typ, addr, offset, size))
    strtab_off = hdrs[e_shstrndx][3]
    secs = {}
    for name, typ, addr, offset, size in hdrs:
        end = d.index(b"\0", strtab_off + name)
        nm = d[strtab_off + name:end].decode()
        if size:
            secs[nm] = (addr, offset, size)
    return d, secs


def main():
    d, secs = load(sys.argv[1])
    for k in sorted(secs):
        a, o, s = secs[k]
        print(f"{k:24s} {a:#018x} {s:#x}")

    def rd(vaddr, n):
        for nm, (a, o, s) in secs.items():
            if a <= vaddr and vaddr + n <= a + s:
                return d[o + (vaddr - a): o + (vaddr - a) + n]
        raise KeyError(hex(vaddr))

    def u64(vaddr):
        return struct.unpack("<Q", rd(vaddr, 8))[0]

    data = [(nm, a, o, s) for nm, (a, o, s) in secs.items() if nm in (".data",)]

    # ---- 1. ctl_table entries by procname pointer -------------------------
    for sname in ("hostname", "pid_max"):
        pat = sname.encode() + b"\0"
        hits = []
        pos = d.find(pat)
        while pos != -1:
            # map file offset -> vaddr
            for nm, (a, o, s) in secs.items():
                if o <= pos < o + s:
                    hits.append((nm, a + (pos - o)))
            pos = d.find(pat, pos + 1)
        print(f"\n== string {sname!r}: {[(n, hex(v)) for n, v in hits]}")
        for nm, sv in hits:
            if nm not in (".rodata", ".rodata.str1.1", ".rodata..mergeable"):
                continue
            needle = struct.pack("<Q", sv)
            for dnm, da, do, ds in data:
                blob = d[do:do + ds]
                p = blob.find(needle)
                while p != -1:
                    if p % 8 == 0:
                        ent = da + p
                        f = rd(ent, 0x40)
                        procname, dptr, maxlen, mode = struct.unpack_from("<QQIH", f, 0)
                        child, handler, poll, e1, e2 = struct.unpack_from("<QQQQQ", f, 0x18)
                        print(f"   entry @ {ent:#x}  data={dptr:#x} maxlen={maxlen}"
                              f" mode={mode:#o} child={child:#x} handler={handler:#x}"
                              f" poll={poll:#x} e1={e1:#x} e2={e2:#x}")
                    p = blob.find(needle, p + 1)

    # ---- 2. init_cred by image -------------------------------------------
    full = struct.pack("<II", 0xFFFFFFFF, 0x1FF)
    sig = struct.pack("<I", 4) + b"\0" * 0x24 + b"\0" * 8 + full + full + full + b"\0" * 8
    print(f"\n== init_cred signature len={len(sig):#x}")
    for dnm, da, do, ds in data:
        blob = d[do:do + ds]
        p = blob.find(sig)
        while p != -1:
            if p % 8 == 0:
                print(f"   init_cred candidate @ {da + p:#x}")
            p = blob.find(sig, p + 1)

    # ---- 3. walk-constraint dumps ----------------------------------------
    for nm, addr in (("selinux_state", 0xffffff8009ded000),
                     ("kptr_restrict", 0xffffff8009dfaca0)):
        try:
            b = rd(addr, 0x50)
        except KeyError as e:
            print(f"\n== {nm}: {e}")
            continue
        print(f"\n== {nm} @ {addr:#x}")
        for i in range(0, len(b), 16):
            print(f"   +{i:#04x}  " + " ".join(f"{x:02x}" for x in b[i:i + 16]))


main()
