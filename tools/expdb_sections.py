#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dump the section table of an MTK/vivo expdb image.

Header magic 0xAEE0DEAD, followed by 64-byte records starting at 0x40:
name[32] + 32 bytes of per-section metadata. This tool prints the raw
qwords next to each name so the layout can be re-derived per device.
"""
import struct
import sys

MAGIC = 0xAEE0DEAD


def main(path: str, first: int = 0x40, last: int = 0x800) -> int:
    with open(path, "rb") as fh:
        head = fh.read(last)
    magic = struct.unpack_from("<I", head, 0)[0]
    print(f"file={path}")
    print(f"magic={magic:#010x} {'OK' if magic == MAGIC else 'UNEXPECTED'}")
    for off in range(first, last, 0x40):
        rec = head[off:off + 0x40]
        if len(rec) < 0x40:
            break
        name = rec[:32].split(b"\0")[0]
        if not name or not all(32 <= c < 127 for c in name):
            continue
        q = struct.unpack("<4Q", rec[32:64])
        print(f"0x{off:04x}  {name.decode():28s} " + "  ".join(f"{v:#x}" for v in q))
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
