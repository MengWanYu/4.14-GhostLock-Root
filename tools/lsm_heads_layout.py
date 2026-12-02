#!/usr/bin/env python3
"""lsm_heads_layout.py — compute struct security_hook_heads layout per config.

Parses include/linux/lsm_hooks.h struct security_hook_heads honoring the
#ifdef conditions against a kconfig-style config, then prints member index,
byte offset and total size.  Read-only analysis tool (no build, no device).

  python tools/lsm_heads_layout.py <lsm_hooks.h> <config> [member ...]
"""
import re
import sys


def parse_config(path):
    on = set()
    for line in open(path, encoding='utf-8', errors='replace'):
        line = line.strip()
        if line.startswith('CONFIG_') and '=' in line:
            on.add(line.split('=')[0])
        elif line.startswith('# CONFIG_') and line.endswith('is not set'):
            pass
    return on


def members(src, on):
    body = []
    stack = []
    started = False
    for line in src:
        t = line.strip()
        if t.startswith('struct security_hook_heads'):
            started = True
            continue
        if not started:
            continue
        if t.startswith('};'):
            break
        if t.startswith('#ifdef'):
            stack.append(t.split()[1] in on)
        elif t.startswith('#ifndef'):
            stack.append(t.split()[1] not in on)
        elif t.startswith('#if'):
            # not expected in this struct; keep permissive
            stack.append(True)
        elif t.startswith('#else'):
            if stack:
                stack[-1] = not stack[-1]
        elif t.startswith('#endif'):
            if stack:
                stack.pop()
        elif not t.startswith('#') and all(stack):
            m = re.match(r'struct list_head ([a-z_0-9]+);', t)
            if m:
                body.append(m.group(1))
    return body


def main():
    hdr, cfg = sys.argv[1], sys.argv[2]
    want = sys.argv[3:]
    on = parse_config(cfg)
    body = members(open(hdr, encoding='utf-8', errors='replace'), on)
    print('members=%d sizeof=0x%x' % (len(body), 16 * len(body)))
    for i, name in enumerate(body):
        if not want or any(w in name for w in want):
            print('%3d  +0x%03x  %s' % (i, 16 * i, name))


if __name__ == '__main__':
    main()
