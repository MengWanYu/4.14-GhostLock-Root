#!/usr/bin/env python3
"""ui_tap.py - locate a UI node on the y7s and tap its centre.

Hard-coded tap coordinates bit us in P99 (the (771,2038) "confirm" point missed
after a layout change), so every UI step should go through a real uiautomator
dump instead.

Usage:
  python tools/ui_tap.py --list                 # print text/desc + bounds
  python tools/ui_tap.py --list --all           # include empty-text nodes
  python tools/ui_tap.py "确定"                  # tap first node whose text/desc contains it
  python tools/ui_tap.py --exact "安装"          # exact text match
  python tools/ui_tap.py --wait "确定" --timeout 30   # poll until it appears, then tap
"""
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

BASH = "C:/Program Files/Git/usr/bin/bash.exe"
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADB = [BASH, os.path.join(REPO, "scripts", "devlock.sh"),
       os.path.join(REPO, "scripts", "y7adb.sh")]


def sh(cmd, timeout=60):
    p = subprocess.run(ADB + ["shell", cmd], capture_output=True, encoding="utf-8",
                       errors="replace", timeout=timeout)
    return p.stdout.replace("\r", "")


def dump():
    sh("uiautomator dump /data/local/tmp/_uitap.xml >/dev/null 2>&1", timeout=60)
    # base64 the dump: reading UTF-8 XML straight through adb shell mangles
    # non-ASCII (Chinese) text with the console codepage.
    p = subprocess.run(ADB + ["shell", "base64 /data/local/tmp/_uitap.xml"],
                       capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    raw = "".join(p.stdout.split())
    try:
        import base64 as _b64
        return _b64.b64decode(raw).decode("utf-8", "replace")
    except Exception:
        return p.stdout.replace(chr(13), "")


def nodes(xml, show_all=False):
    out = []
    try:
        root = ET.fromstring(xml[xml.index("<?xml"):] if "<?xml" in xml else xml)
    except Exception:
        return out
    for n in root.iter("node"):
        text = n.get("text", "")
        desc = n.get("content-desc", "")
        bounds = n.get("bounds", "")
        if not show_all and not text and not desc:
            continue
        m = re.match(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]", bounds)
        if not m:
            continue
        x1, y1, x2, y2 = (int(v) for v in m.groups())
        out.append({
            "text": text, "desc": desc,
            "x1": x1, "y1": y1, "x2": x2, "y2": y2,
            "cx": (x1 + x2) // 2, "cy": (y1 + y2) // 2,
            "clickable": n.get("clickable") == "true",
        })
    return out


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    show_all = "--all" in args
    args = [a for a in args if a != "--all"]
    if args[0] == "--list":
        for n in nodes(dump(), show_all):
            print("text=%-28r desc=%-20r bounds=[%d,%d][%d,%d] centre=(%d,%d) clickable=%s"
                  % (n["text"][:28], n["desc"][:20], n["x1"], n["y1"], n["x2"], n["y2"],
                     n["cx"], n["cy"], n["clickable"]))
        return 0

    wait = False
    timeout = 15
    exact = False
    if "--wait" in args:
        wait = True
        args.remove("--wait")
    if "--timeout" in args:
        i = args.index("--timeout")
        timeout = int(args[i + 1])
        del args[i:i + 2]
    if "--exact" in args:
        exact = True
        args.remove("--exact")
    pat = args[0]

    deadline = time.time() + (timeout if wait else 0)
    while True:
        cand = []
        for n in nodes(dump(), True):
            hay = (n["text"] or "") + "\x00" + (n["desc"] or "")
            if exact:
                hit = n["text"] == pat or n["desc"] == pat
            else:
                hit = pat in hay
            if hit:
                cand.append(n)
        # prefer clickable nodes
        cand.sort(key=lambda n: (not n["clickable"], -(n["x2"] - n["x1"])))
        if cand:
            n = cand[0]
            sh("input tap %d %d" % (n["cx"], n["cy"]))
            print("tapped %r at (%d,%d)" % (n["text"] or n["desc"], n["cx"], n["cy"]))
            return 0
        if time.time() >= deadline:
            print("not found: %r" % pat, file=sys.stderr)
            return 1
        time.sleep(2)


if __name__ == "__main__":
    sys.exit(main())
