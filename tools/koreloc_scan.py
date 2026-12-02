#!/usr/bin/env python3
"""koreloc_scan.py — derive data symbols from the y7s kernel ELF.

This kernel has CONFIG_KALLSYMS_ALL off, so data symbols (sys_call_table,
init_task, ...) are absent from kallsyms.  The ELF built from the boot image
carries 191k R_AARCH64_RELATIVE relocations; the arm64 boot relocate() applies
exactly those, so (r_offset, addend) is a faithful static address -> static
value map.  Everything below is read from that map, never guessed.

  python tools/koreloc_scan.py syscall   # dump the arm64 + compat tables
  python tools/koreloc_scan.py self      # find empty list heads (init_task.tasks)
  python tools/koreloc_scan.py koreloc   # the constants table for the KSU module

Verification anchors used: arm64 syscall 0 is sys_io_setup, 48 sys_faccessat,
56 sys_openat, 64 sys_write, 172 sys_getpid, 222 sys_mmap; an empty list_head
has next == prev == &head.
"""
import struct
import sys

ELF = 'kernel/vmlinux_y7s_A11.elf'
SYM = 'kernel/vmlinux_y7s_A11.sym'
M = 0xFFFFFFFFFFFFFFFF
TEXT_LO, TEXT_HI = 0xffffff8008080800, 0xffffff80098ede80


def load():
    d = open(ELF, 'rb').read()
    shoff = struct.unpack_from('<Q', d, 0x28)[0]
    shent = struct.unpack_from('<H', d, 0x3a)[0]
    shnum = struct.unpack_from('<H', d, 0x3c)[0]
    shstr = struct.unpack_from('<H', d, 0x3e)[0]
    secs = [list(struct.unpack_from('<IIQQQQIIQQ', d, shoff + i * shent))
            for i in range(shnum)]
    base = secs[shstr][4]
    nm = lambda o: d[base + o:d.index(b'\0', base + o)].decode()
    rela = [s for s in secs if nm(s[0]) == '.rela.dyn'][0]
    lut = {}
    for j in range(rela[5] // 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', d, rela[4] + j * 24)
        if (r_info & 0xffffffff) == 1027:          # R_AARCH64_RELATIVE
            lut[r_off] = r_add & M
    syms = {}
    for line in open(SYM, encoding='utf-8', errors='replace'):
        p = line.split()
        if len(p) >= 2:
            try:
                syms[int(p[0], 16) & M] = p[1]
            except ValueError:
                pass
    return lut, syms


def table(lut, syms, base, count=320, name=''):
    print('%s@ %#x' % (name + ' ' if name else '', base))
    for k in range(count):
        a = lut.get(base + k * 8)
        if a is None:
            continue
        print('  [%3d] %#x %s' % (k, a, syms.get(a, '')))


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else 'koreloc'
    lut, syms = load()
    if mode == 'syscall':
        table(lut, syms, 0xffffff8009152000, 512, 'arm64 sys_call_table')
        table(lut, syms, 0xffffff8009155000, 440, 'aarch32 compat sys_call_table')
        return
    if mode == 'self':
        for o in sorted(lut):
            if TEXT_LO <= o <= TEXT_HI:
                continue
            if lut[o] == o and lut.get(o + 8) == o:
                print('empty list_head %#x' % o)
        return
    print('# koreloc constants (static; add the KASLR slide at runtime)')
    rows = [
        ('sys_call_table (arm64)', 0xffffff8009152000,
         'RELA run; [0]=sys_io_setup [48]=sys_faccessat [56]=sys_openat'),
        ('sys_call_table (compat)', 0xffffff8009155000,
         'RELA run; [0]=sys_restart_syscall [3]=sys_read'),
        ('init_task', 0xffffff8009dfbd40,
         'tasks self-list-head at +0x508 = 0xffffff8009dfc248'),
        ('init_task.tasks', 0xffffff8009dfc248,
         'empty list head: next==prev==0xffffff8009dfc248 (two RELAs)'),
        ('sys_faccessat', lut.get(0xffffff8009152000 + 48 * 8),
         'slot 48 of the arm64 table'),
        ('sys_openat', lut.get(0xffffff8009152000 + 56 * 8),
         'slot 56'),
        ('sys_read', lut.get(0xffffff8009152000 + 63 * 8),
         'slot 63'),
        ('sys_write', lut.get(0xffffff8009152000 + 64 * 8),
         'slot 64'),
        ('sys_execve', lut.get(0xffffff8009152000 + 221 * 8),
         'slot 221 (symbol missing from the text dump)'),
        ('sys_ni_syscall', 0xffffff80080e29b0,
         'from the symbol dump'),
    ]
    for n, a, why in rows:
        print('%-26s %#018x   ; %s' % (n, a & M, why))
    print('; NOTE boot_id (.data buffer for /proc/sys/kernel/random/boot_id) is')
    print(';      runtime-random content, no RELA points at it; the G4 tool uses')
    print(';      static 0xffffff8009eaa630 - verify at runtime with a 16-byte read.')
    print('; entries 292.. of the arm64 table are sys_vm86old filler => table ends ~292.')


if __name__ == '__main__':
    main()
