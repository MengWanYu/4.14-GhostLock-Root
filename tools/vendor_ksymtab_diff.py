#!/usr/bin/env python3
"""Extract vendor __ksymtab_strings export-name blob from the reconstructed ELF
and diff the 155 UND list against it -> which UNDs the DEVICE kernel cannot
resolve itself (donor-exported assumption fails for those)."""
import struct, re

VENDOR = "kernel/vmlinux_y7s_A11.elf"
UND = "dumps/und_list_155.txt"

d = open(VENDOR, "rb").read()
e_phoff, = struct.unpack_from("<Q", d, 0x20)
e_phentsize, e_phnum = struct.unpack_from("<HH", d, 0x36)
loads = []
for i in range(e_phnum):
    o = e_phoff + i * e_phentsize
    p_type, p_flags = struct.unpack_from("<II", d, o)
    p_offset, p_vaddr, _, p_filesz, _ = struct.unpack_from("<QQQQQ", d, o + 8)
    if p_type == 1 and p_filesz:
        loads.append((p_offset, p_filesz, p_vaddr))

# scan for ksymtab_strings-like clusters: long runs of short NUL-terminated
# C-identifier tokens.
tok = re.compile(rb"[A-Za-z_][A-Za-z0-9_.]{0,62}\x00")
best = []  # (run_len_bytes, file_off, vaddr, names)
for off, fsz, vaddr in loads:
    blob = d[off:off + fsz]
    i = 0
    run_start = None
    run_tokens = 0
    pos = 0
    while pos < len(blob):
        m = tok.match(blob, pos)
        if m:
            if run_start is None:
                run_start = pos
            run_tokens += 1
            pos = m.end()
        else:
            if run_start is not None and run_tokens >= 200 and (pos - run_start) > 4000:
                best.append((pos - run_start, off + run_start, vaddr + run_start,
                            blob[run_start:pos]))
            run_start = None
            run_tokens = 0
            pos += 1
    if run_start is not None and run_tokens >= 200:
        best.append((pos - run_start, off + run_start, vaddr + run_start, blob[run_start:pos]))

best.sort(reverse=True, key=lambda x: x[0])
print("top clusters (bytes, file_off, vaddr, n_names):")
allnames = set()
for ln, foff, va, blob in best[:6]:
    names = blob.split(b"\x00")
    names = [n.decode() for n in names if n]
    print("  %7d 0x%x 0x%x  %d  (first=%s last=%s)" % (ln, foff, va, len(names), names[0], names[-1]))
    allnames.update(names)

und = [l.strip() for l in open(UND) if l.strip()]
print("UND list: %d names" % len(und))
missing = [n for n in und if n not in allnames]
print("MISSING from vendor exports: %d" % len(missing))
for n in und:
    print("  %-28s %s" % (n, "OK" if n in allnames else "** MISSING **"))
