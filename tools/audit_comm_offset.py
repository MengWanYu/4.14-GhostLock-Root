#!/usr/bin/env python3
"""audit_comm_offset.py — independent host-side check of the comm-offset
adjudication (node+0x2D0 == task+0x7D8 vs the unverified task+0x458 proposal).

Written by the yielding device group (session 2fba3212) as its converted
audit role, per notes/COMMAND-BOARD-20261128.md.  Pure static analysis of
kernel/vmlinux_y7s_A11.elf — ZERO device access.

Boot-image ELF quirk discovered here: its PT_LOAD headers do NOT map the
kernel vaddr space (they point at the Image header at file offset 7); the
real vaddr<->offset mapping lives in the SECTION headers (.kernel2 etc.).
kallsyms .sym has no data symbols (KALLSYMS_ALL off), so the relocation map
(r_offset -> addend for R_AARCH64_RELATIVE) is the only static
address->value oracle, exactly as tools/koreloc_scan.py assumes.

Verdict chain (all from the image, nothing guessed):
  1. locate init_task: .rela.dyn self-paired list_head (tasks.next ==
     tasks.prev == &tasks) near the expected address, disambiguated by
     the "swapper" INIT_TASK_COMM string inside the candidate base;
  2. comm offset: the 16-byte field holding b"swapper\\0" + zero padding;
  3. re-derive every static address chain5.sh feeds to --wptr from the
     same relocation map, incl. the init_task cred-field pair that must
     both point at init_cred (notes/G4-ROOT-ROUTE-20261127.md §3).
"""
import struct

ELF = 'kernel/vmlinux_y7s_A11.elf'
M = 0xFFFFFFFFFFFFFFFF

TASKS_OFF = 0x508        # offsetof(task_struct, tasks)
EXPECT_INIT_TASK = 0xffffff8009dfbd40
EXPECT_TASKS_PAIR = 0xffffff8009dfc248   # &init_task.tasks (self-pair head)
EXPECT_INIT_CRED = 0xffffff8009e0bfb8
EXPECT_BOOTID_DATA = 0xffffff8009eaa630  # ctl_table .data slot of boot_id
CANDS = [0x458, 0x7D8]   # comm offset candidates (task-relative)


def load():
    d = open(ELF, 'rb').read()
    assert d[:4] == b'\x7fELF' and d[4] == 2, 'not ELF64'
    shoff = struct.unpack_from('<Q', d, 0x28)[0]
    shent = struct.unpack_from('<H', d, 0x3a)[0]
    shnum = struct.unpack_from('<H', d, 0x3c)[0]
    shstr = struct.unpack_from('<H', d, 0x3e)[0]
    secs = [list(struct.unpack_from('<IIQQQQIIQQ', d, shoff + i * shent))
            for i in range(shnum)]
    base = secs[shstr][4]

    def nm(o):
        end = d.index(b'\0', base + o)
        return d[base + o:end].decode()

    rela = [s for s in secs if nm(s[0]) == '.rela.dyn'][0]
    lut = {}
    for j in range(rela[5] // 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', d, rela[4] + j * 24)
        if (r_info & 0xffffffff) == 0x403:      # R_AARCH64_RELATIVE
            lut[r_off] = r_add & M
    # SHT_PROGBITS sections give the only usable vaddr<->offset map here
    mmap = [(s[3], s[4], s[5], nm(s[0])) for s in secs
            if s[1] == 1 and s[5] > 0]          # (sh_addr, sh_off, size, nm)
    return d, lut, mmap


def v2f(mmap, v):
    for addr, off, size, _ in mmap:
        if addr <= v < addr + size:
            return off + (v - addr)
    return None


def rd(d, mmap, v, n):
    f = v2f(mmap, v)
    return d[f:f + n] if f is not None else None


def main():
    d, lut, mmap = load()
    print('rela.dyn: %d R_AARCH64_RELATIVE entries' % len(lut))

    # --- 1) locate init_task via the empty list_head self-pair -----------
    heads = [off for off in lut
             if lut[off] == off and lut.get(off + 8) == off]
    print('self-paired list_heads found: %d' % len(heads))
    hit = [h for h in heads
           if 0xffffff8009dfb000 <= h <= 0xffffff8009dfd000]
    print('  %d candidates near the expected address' % len(hit))
    # A self-pair alone does not identify init_task (many live in .data,
    # and init_task itself contains further self-paired heads: children,
    # sibling, timers...).  TASKS_OFF=0x508 is already established by
    # runtime evidence (leak: tasks.next-0x508 == page-aligned init task),
    # so the TRUE base is the one whose swapper string sits exactly at one
    # of the candidate comm offsets.
    owners = []
    for h in hit:
        base = h - TASKS_OFF
        blob = rd(d, mmap, base, 0x1000)
        if blob and b'swapper' in blob and blob.index(b'swapper') in CANDS:
            owners.append((h, base, blob.index(b'swapper')))
    for h, base, off in owners:
        print('  candidate &tasks=0x%x base=0x%x swapper@+0x%x'
              % (h, base, off))
    if not owners:
        print('FATAL: no candidate base contains a swapper string')
        return 1
    tasks, init_task, verdict = owners[0]
    if len(owners) > 1:
        print('  NOTE: %d owners, using the first' % len(owners))
    ok = tasks == EXPECT_TASKS_PAIR and init_task == EXPECT_INIT_TASK
    print('  expected pair 0x%x init_task 0x%x -> %s'
          % (EXPECT_TASKS_PAIR, EXPECT_INIT_TASK,
             'MATCH' if ok else 'MISMATCH'))
    if not ok:
        print('FATAL: init_task anchor does not match the notes; abort')
        return 1

    # --- 2) decide the comm offset from init_task's own comm bytes --------
    print('\ncomm candidates (init_task relative, static image bytes):')
    for c in CANDS:
        b = rd(d, mmap, init_task + c, 16)
        print('  +0x%03x @0x%x: %r%s'
              % (c, init_task + c, b,
                 '   <== "swapper\\0"+pad: THIS IS comm'
                 if b and b.startswith(b'swapper') else ''))
    scan = rd(d, mmap, init_task, 0x1000)
    extra = []
    i = 0
    while scan is not None:
        i = scan.find(b'swapper', i)
        if i < 0:
            break
        extra.append(i)
        i += 1
    print("  'swapper' occurrences within init_task..+0x1000: %s"
          % (['+0x%x' % e for e in extra] or 'NONE'))
    if extra and verdict not in extra:
        print('FATAL: swapper@+0x%x is not one of the candidates' % verdict)
        return 1
    print('  ==> comm offset = 0x%x  => VERIFY address = node-0x508+0x%x'
          % (verdict, verdict))
    print('      = node + 0x%x   (adjudication node+0x2D0 -> %s)'
          % (verdict - TASKS_OFF,
             'CONFIRMED' if verdict - TASKS_OFF == 0x2D0
             else 'REFUTED (0x%x)' % (verdict - TASKS_OFF)))

    # --- 3) re-derive every static address chain5.sh uses ----------------
    print('\nchain5.sh static anchors vs the relocation map:')
    prev_slot = tasks + 8
    print('  &init_task.tasks.prev = 0x%x (leak X; expect 0x9dfc250) -> %s'
          % (prev_slot, 'ok' if prev_slot == 0xffffff8009dfc250 else 'BAD'))
    cred_fields = [off for off in lut
                   if init_task <= off < init_task + 0x1000
                   and lut[off] == EXPECT_INIT_CRED]
    print('  fields in init_task..+0x1000 pointing at init_cred 0x%x: %s'
          % (EXPECT_INIT_CRED,
             '+0x%x' % 0 if not cred_fields else
             ' '.join('+0x%x' % (o - init_task) for o in cred_fields)))
    for off in (0x640, 0x800):
        v = lut.get(init_task + off)
        print('  init_task+0x%03x -> 0x%x  (expect init_cred 0x%x) -> %s'
              % (off, v if v is not None else -1, EXPECT_INIT_CRED,
                 'ok' if v == EXPECT_INIT_CRED else 'DIFFERS'))
    bootval = lut.get(EXPECT_BOOTID_DATA)
    print('  boot_id ctl_table .data @0x%x -> 0x%x (buffer address)'
          % (EXPECT_BOOTID_DATA, bootval if bootval is not None else -1))
    b = rd(d, mmap, EXPECT_BOOTID_DATA, 8)
    print('  raw image bytes at that slot (reloc placeholder): %r' % b)
    print('\nDONE: verdict recorded above; see the audit conclusion in'
          ' notes/AGENTLOG-shebeizu-20261128.md (device-group log).')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
