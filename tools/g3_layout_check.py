#!/usr/bin/env python3
"""g3_layout_check.py — independent (second-path) verification of the y7s G3
stamp-window layout.

It does NOT trust the C compiler: it re-parses src/g3_layout_y7s.h, re-derives
the window geometry, and re-checks every invariant from
notes/G3-DESIGN-Y7S.md.  Any drift between the document, the header and the
kernel evidence shows up as a FAIL.

Usage:  python tools/g3_layout_check.py [--markdown]

No device access, no build, read-only.
"""
import re
import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))
HEADER = os.path.join(HERE, '..', 'src', 'g3_layout_y7s.h')

KINDS = ['G3K_ZERO', 'G3K_FAKELOCK', 'G3K_F', 'G3K_T', 'G3K_R', 'G3K_PC',
         'G3K_PRIO', 'G3K_MINOR', 'G3K_MINOR_HI', 'G3K_MAGIC', 'G3K_SELF']

fails = []


def fail(msg):
    fails.append(msg)


def load_defines(text):
    d = {}
    for m in re.finditer(r'^#define\s+(G3_[A-Z0-9_]+)\s+([^\s/]+)', text, re.M):
        name, val = m.group(1), m.group(2)
        val = re.sub(r'[uUlL]+$', '', val)
        try:
            d[name] = int(val, 0)
        except ValueError:
            pass
    return d


def load_slots(text):
    body = re.search(r'g3_slots\[\]\s*=\s*\{(.*?)\n\};', text, re.S)
    if not body:
        fail('g3_slots[] table not found')
        return []
    rows = []
    for m in re.finditer(
            r'\{\s*(0x[0-9A-Fa-f]+),\s*(\d+),\s*(G3K_[A-Z_]+),\s*"([^"]*)",\s*"([^"]*)",\s*"([^"]*)"',
            body.group(1)):
        rows.append({'off': int(m.group(1), 16), 'width': int(m.group(2)),
                     'kind': m.group(3), 'name': m.group(4),
                     'consumer': m.group(5), 'fail': m.group(6)})
    return rows


def main():
    md = '--markdown' in sys.argv
    text = open(HEADER, 'r', encoding='utf-8').read()
    d = load_defines(text)
    rows = load_slots(text)

    # ---- 1. geometry (re-derived, not read back) ------------------------
    s_frame = d.get('G3_S_FRAME_SIZE')
    e_inpage = d.get('G3_E_INPAGE')
    depth = d.get('G3_GREQS_DEPTH')
    w_size = d.get('G3_W_SIZE')

    if s_frame != 0x140:
        fail('S_FRAME_SIZE %r != 0x140 (18x sub sp,sp,#0x140 in .entry.text)' % s_frame)
    if e_inpage != 0x4000 - s_frame:
        fail('E_INPAGE %r != 0x4000 - S_FRAME_SIZE' % e_inpage)
    w_inpage = 0x4000 - s_frame - depth
    if d.get('G3_W_INPAGE') != w_inpage:
        fail('W_INPAGE %r != %#x' % (d.get('G3_W_INPAGE'), w_inpage))
    if w_inpage != 0x3C90:
        fail('W in-page %#x != 0x3C90' % w_inpage)
    if depth != 0x230:
        fail('greqs depth %r != 0x230 (WINDOW-GEOMETRY §A)' % depth)
    if w_size != 264:
        fail('window size %r != 264' % w_size)

    # ---- 2. anchors ------------------------------------------------------
    W = 0
    fa = d.get('G3_FAKELOCK_OFF')
    F = d.get('G3_F_OFF')
    R = d.get('G3_R_OFF')
    T = d.get('G3_T_OFF')
    if R != F + 0x18:
        fail('R %#x != F+0x18' % R)
    if T + d.get('G3_T_SPAN') != w_size:
        fail('T+span %#x != window end %#x' % (T + d.get('G3_T_SPAN'), w_size))
    if F + 0x18 + 8 > 0x50:
        fail('R %#x reaches the waiter domain [0x50,0x98)' % R)
    if fa + d.get('G3_FAKELOCK_END') > F:
        fail('fake_lock overlaps F')
    if fa != 0:
        fail('fake_lock expected at W+0 (low fragment head)')

    # ---- 3. table: contiguous, complete, in-window ------------------------
    if len(rows) != 36:
        fail('slot count %d != 36 (doc table rows)' % len(rows))
    pos = 0
    for r in rows:
        if r['off'] != pos:
            fail('gap/overlap at %#x (row %s)' % (pos, r['name']))
        if r['width'] not in (4, 8):
            fail('bad width %d at %#x' % (r['width'], r['off']))
        if r['off'] + r['width'] > w_size:
            fail('row %s runs past the 264B copy' % r['name'])
        if r['kind'] not in KINDS:
            fail('unknown kind %s' % r['kind'])
        pos += r['width']
    if pos != w_size:
        fail('table covers %#x bytes, window is %#x' % (pos, w_size))

    by_off = {r['off']: r for r in rows}

    # ---- 4. waiter domain coincides, never displaces ----------------------
    # The chain requires exactly these values inside [0x50,0x98):
    forced = {
        0x50: 'G3K_PC',        # tree.__rb_parent_color
        0x58: 'G3K_R',         # tree.rb_right
        0x60: 'G3K_ZERO',      # tree.rb_left (case-1 requirement)
        0x88: 'G3K_FAKELOCK',  # waiter->lock
        0x90: 'G3K_PRIO',      # waiter->prio
    }
    for off, kind in forced.items():
        if off not in by_off:
            fail('missing waiter slot %#x' % off)
        elif by_off[off]['kind'] != kind:
            fail('waiter slot %#x kind %s != %s' % (off, by_off[off]['kind'], kind))
    # everything else inside the domain must be ZERO
    for off in range(0x50, 0x98, 4):
        if off in by_off and off not in forced and by_off[off]['kind'] != 'G3K_ZERO':
            fail('waiter-domain slot %#x is %s, expected ZERO' % (off, by_off[off]['kind']))

    # ---- 5. what the chain itself overwrites after the erase -------------
    chain_writes = {0x50: 8, 0x90: 4, 0x98: 8}   # RB_CLEAR_NODE, prio, *(task+0x3c8)
    critical = set()
    for f_off in (d['G3_FOPS_OWNER'], d['G3_FOPS_OPEN'], d['G3_FOPS_FLUSH'],
                  d['G3_FOPS_RELEASE'], d['G3_FOPS_FASYNC'],
                  d['G3_FOPS_UNLOCKED_IOCTL'], d['G3_FOPS_MMAP']):
        critical.add(T + f_off)
    for off in critical:
        if off in chain_writes:
            fail('critical fops slot %#x is overwritten by the chain' % off)
        if by_off.get(off, {}).get('kind') != 'G3K_ZERO':
            fail('critical fops slot %#x is not ZERO' % off)

    # ---- 6. family2 hard constraint --------------------------------------
    low16 = w_inpage & 0xFFFF          # stack base is 16 KiB aligned
    if low16 == 0x000A:
        fail('family2 u16 == 0x000A')
    if by_off[0x88]['kind'] != 'G3K_FAKELOCK':
        fail('0x88 must hold fake_lock (== family2 slot)')

    # ---- 7. misc_open reachability ---------------------------------------
    if by_off[F]['kind'] != 'G3K_MINOR':
        fail('F.minor missing at %#x' % F)
    if by_off[F + d['G3_MISCDEV_FOPS']]['kind'] != 'G3K_T':
        fail('F.fops missing at %#x' % (F + d['G3_MISCDEV_FOPS']))
    if by_off[R]['kind'] not in ('G3K_PC', 'G3K_R'):
        fail('list node slot %#x must hold A-8 (the value rb_erase writes there)' % R)
    if d['G3_MISCDEV_LIST'] != 0x18 or d['G3_MISCDEV_MINOR'] != 0x00:
        fail('miscdevice offsets changed (misc_open evidence)')

    # ---- 8. poisoned (non-zero, non-callable) fops slots ------------------
    poison = []
    for off, r in sorted(by_off.items()):
        if T <= off < T + d['G3_T_SPAN'] and r['kind'] != 'G3K_ZERO':
            poison.append((off - T, r['kind'], r['name']))

    # ---- report -----------------------------------------------------------
    if not md:
        print('header : %s' % os.path.normpath(HEADER))
        print('frame  : S_FRAME_SIZE=%#x  E=%#x  W=%#x (in-page)  window=%d B'
              % (s_frame, e_inpage, w_inpage, w_size))
        print('anchors: fake_lock=%#x F=%#x R=%#x T=%#x (T ends at %#x)'
              % (fa, F, R, T, T + d['G3_T_SPAN']))
        print('slots  : %d rows, %d bytes covered' % (len(rows), pos))
        print('family2: u16 @0x88 = %#06x (!= 0x000a) -> -EADDRNOTAVAIL path ok' % low16)
        print('poison : ' + ', '.join('T+%#04x=%s' % (p[0], p[1]) for p in poison))
        print('')
        if fails:
            print('FAIL (%d)' % len(fails))
            for f in fails:
                print('  - ' + f)
            return 1
        print('PASS — window table, geometry and waiter-domain coincidence all consistent')
        return 0

    # markdown for the design document
    print('| W+off | bytes | 写入值 | 字段 | 被谁读 | 失效后果 |')
    print('|---|---|---|---|---|---|')
    valtxt = {
        'G3K_ZERO': '0',
        'G3K_FAKELOCK': '`W+0x00`',
        'G3K_F': '`W+0x30`',
        'G3K_T': '`W+0x60`',
        'G3K_R': '`W+0x48`',
        'G3K_PC': '`A-8`',
        'G3K_PRIO': '`130`',
        'G3K_MINOR': '`126 | 0xFFFFFFFF<<32`',
        'G3K_MINOR_HI': '`0xFFFFFFFF`',
        'G3K_MAGIC': '`0x793773735F723367`',
        'G3K_SELF': '`W`',
    }
    for r in rows:
        print('| `%#04x` | %d | %s | `%s` | %s | %s |'
              % (r['off'], r['width'], valtxt.get(r['kind'], '?'), r['name'],
                 r['consumer'], r['fail']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
