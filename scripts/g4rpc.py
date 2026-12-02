#!/usr/bin/env python3
# g4rpc.py — RPC driver for the g4_root daemon bridge (kr/kw/dump)
# usage examples:
#   python g4rpc.py kr <hexaddr> [len]
#   python g4rpc.py kw <hexaddr> <hexqword>
#   python g4rpc.py dump <hexaddr> <len>
#   python g4rpc.py probe
import subprocess, sys, time, re, os

ADB = "C:/Users/<USER>/Desktop/platform-tools/adb"
ENV = dict(os.environ)
ENV["MSYS_NO_PATHCONV"] = "1"

def adb_shell(cmd):
    r = subprocess.run([ADB, "shell", cmd], capture_output=True, text=True, env=ENV, timeout=30)
    return r.stdout

def rpc(op):
    adb_shell(f"echo '{op}' > /data/local/tmp/mwysu.cmd")
    time.sleep(11)
    return adb_shell("cat /data/local/tmp/mwysu.out")

def parse_kr(out):
    m = {}
    for line in out.splitlines():
        mm = re.match(r"([0-9a-fx]+) \+([0-9a-f]{3}): ([0-9a-f]{16})", line.strip())
        if mm:
            m[int(mm.group(2), 16)] = int(mm.group(3), 16)
    return m

if __name__ == "__main__":
    op = sys.argv[1]
    if op == "kr":
        addr = sys.argv[2]
        ln = sys.argv[3] if len(sys.argv) > 3 else "8"
        out = rpc(f"kr {addr} {ln}")
        m = parse_kr(out)
        if m:
            for off in sorted(m):
                print(f"+{off:03x}: {m[off]:016x}")
        else:
            print(out.strip())
    elif op == "kw":
        out = rpc(f"kw {sys.argv[2]} {sys.argv[3]}")
        print(out.strip())
    elif op == "dump":
        out = rpc(f"dump {sys.argv[2]} {sys.argv[3]}")
        print(out.strip())
    elif op == "probe":
        print(rpc("probe").strip())
    elif op == "raw":
        print(rpc(" ".join(sys.argv[2:])).strip())
