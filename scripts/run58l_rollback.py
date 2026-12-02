#!/usr/bin/env python3
"""run-58L emergency rollback: restore patched state from chainA abort.

Current field state (verified from chainA log):
  - Permissive (flip applied, state bit8=0)
  - veto byte 0xC1 (patched)
  - fixmap slot 1030 STILL PLANTED (bm_pte PTE @0xFFFFFF800A1E8FD0
    holds 0x680000415A7F13; chainA S4 missed the clear-on-success)
  - holder pid 22846 alive (t00l4 sleep < sdc48)
Rollback order: kill holder -> veto 0xC1->0xDB via live alias ->
clear slot -> restore SELinux state -> verify both.
"""
import subprocess, time, re, os, sys

ADB = "C:/Users/<USER>/Desktop/platform-tools/adb"
ENV = dict(os.environ); ENV["MSYS_NO_PATHCONV"] = "1"
TMP = "/data/local/tmp"
CMD = TMP + "/mwysc2.cmd"
OUT = TMP + "/mwysc.out"
LOG = []
T0 = time.time()

KVOFF_STATIC = 0xFFFFFF80098A56B8
BM_PTE_STATIC = 0xFFFFFF800A1E8000
SELINUX_STATE_STATIC = 0xFFFFFF80098A6900
STATE_PAGE_OFF = 0x900
STATE_EXPECT = 0x0001010101000100
VIVO_ATTRS = 0x68000000000F13
IMG_BASE_STATIC = 0xFFFFFF8008080000
PTN_PAGE_STATIC = 0xFFFFFF80095A7000
VETO_QWORD_STATIC = 0xFFFFFF80095A7438
VETO_BYTE_OFF = 0x438
ORIG_Q = 0xD7DB00C3C2D3C300
DRAM_LO, DRAM_HI = 0x40000000, 0x300000000

def log(s):
    line = "[%6.1fs] %s" % (time.time() - T0, s)
    print(line, flush=True); LOG.append(line)

def adb_shell(cmd, timeout=40, retries=2):
    for att in range(retries + 1):
        try:
            r = subprocess.run(
                [ADB, "shell", "input keyevent KEYCODE_SLEEP; " + cmd],
                capture_output=True, text=True, env=ENV, timeout=timeout)
            return (r.stdout + r.stderr).strip()
        except subprocess.TimeoutExpired:
            if att == retries:
                raise
            time.sleep(3)

_NONCE = [0]

def rpc(op, wait=14):
    _NONCE[0] += 1
    adb_shell(": > %s; echo '%s #n%d' > %s" % (OUT, op, _NONCE[0], CMD),
              timeout=30)
    time.sleep(wait)
    return adb_shell("cat %s" % OUT, timeout=60)

def krmap(out):
    m = {}
    for line in out.splitlines():
        mm = re.match(r"[0-9a-fx]+ \+([0-9a-f]{3}): ([0-9a-f]{16})",
                      line.strip())
        if mm:
            m[int(mm.group(1), 16)] = int(mm.group(2), 16)
    return m

def kr(addr, ln=8, tag="", need=True):
    out = rpc("kr %x %d" % (addr, ln))
    m = krmap(out)
    if not m and need:
        log("[FAIL] kr %s %#x -> %r" % (tag, addr, out[:200]))
        sys.exit(3)
    return m

def kw(addr, val, tag=""):
    out = rpc("kw %x %x" % (addr, val))
    ok = "KW-OK" in out
    log("  [kw %s] %#x <- %#x : %s" %
        (tag, addr, val, out.replace(chr(10), " | ")[:150]))
    return ok

# ---------- S9 kill holder ----------
hp = adb_shell("pidof sleep")
log("holder before kill: %r" % hp)
if hp:
    adb_shell("kill -9 %s" % hp.split()[-1])
    time.sleep(2)
log("holder after kill: %r" % adb_shell("pidof sleep"))

# ---------- R1 read current slide ----------
out = adb_shell(
    "grep -m1 'slide=' %s/g4_root_v221e_run58j_final_20260913.log" % TMP)
SLIDE = int(re.search(r"slide=(0x[0-9a-f]+)", out).group(1), 16)
log("slide=%#x" % SLIDE)

# ---------- R2 veto rollback via LIVE slot 1030 alias ----------
m = kr(KVOFF_STATIC, 8, "kvo")
voff = m[0]
pa = (PTN_PAGE_STATIC + SLIDE) - voff
img_pa = (IMG_BASE_STATIC + SLIDE) - voff
log("kvo=%#x vetoPA=%#x imgPA=%#x" % (voff, pa, img_pa))
if img_pa != 0x40080000:
    log("[ABORT] PA gates"); sys.exit(6)
slot_va = 0xFFFFFFBEFE7FA000  # slot 1030 alias window (chainA planted)
pte_addr = 0xFFFFFF800A1E8FD0
m = kr(pte_addr, 8, "pte1030 live")
pte_val = m[0]
log("slot1030 PTE = %#x" % pte_val)
if pte_val == 0:
    log("[ABORT] slot already cleared? checking veto byte direct")
    m = kr(VETO_QWORD_STATIC, 8, "veto direct")
    log("veto byte now %#04x" % ((m[0] >> 48) & 0xFF))
else:
    m = kr(slot_va + VETO_BYTE_OFF, 8, "alias live")
    q = m[0]
    b = (q >> 48) & 0xFF
    log("alias veto byte = %#04x" % b)
    if b == 0xC1:
        if not kw(slot_va + VETO_BYTE_OFF, ORIG_Q, "rollback veto"):
            sys.exit(12)
    m = kr(VETO_QWORD_STATIC, 8, "verify rb")
    b2 = (m[0] >> 48) & 0xFF
    log("veto byte after rollback = %#04x %s" %
        (b2, "RESTORED" if b2 == 0xDB else "FAIL"))
    if b2 != 0xDB:
        sys.exit(13)
    if not kw(pte_addr, 0, "clear slot1030"):
        sys.exit(14)

# ---------- R3 SELinux restore ----------
m = kr(SELINUX_STATE_STATIC, 8, "state now")
state_q = m[0]
log("state now = %#x" % state_q)
if state_q != STATE_EXPECT:
    # restore: plant slot on STATE page, write original value
    pa2 = (SELINUX_STATE_STATIC + SLIDE) - voff
    # find virgin slot (1031+)
    SLOT = None
    for cand in (1031, 1032, 1033, 1034, 1035, 1036, 1037):
        cva = 0xFFFFFFBEFEC00000 - (cand << 12)
        cidx = (cva >> 12) & 0x1FF
        m = kr(BM_PTE_STATIC + 8 * cidx, 8, "ptecand %d" % cand)
        if m and m[0] == 0 and SLOT is None:
            SLOT = cand
    if SLOT is None:
        log("[ABORT] no virgin slot for perm restore"); sys.exit(8)
    sva = 0xFFFFFFBEFEC00000 - (SLOT << 12)
    spte = BM_PTE_STATIC + 8 * ((sva >> 12) & 0x1FF)
    if not kw(spte, (pa2 & 0xFFFFFFFFF000) | VIVO_ATTRS, "plant permrb"):
        sys.exit(9)
    m = kr(sva + STATE_PAGE_OFF, 8, "alias permrb")
    if m[0] != state_q:
        kw(spte, 0, "clear mismatch"); sys.exit(10)
    if not kw(sva + STATE_PAGE_OFF, STATE_EXPECT, "restore perm"):
        kw(spte, 0, "clear"); sys.exit(11)
    m = kr(SELINUX_STATE_STATIC, 8, "verify permrb")
    log("state restored = %#x %s" %
        (m[0], "OK" if m[0] == STATE_EXPECT else "FAIL"))
    kw(spte, 0, "clear permrb slot")
else:
    log("state already stock Enforcing")

# ---------- R4 final verify ----------
log("getenforce: %s" % adb_shell("getenforce"))
probe = adb_shell("cd %s && ./t00l4 -c 'head -c 4 /dev/block/sdc48 "
                  "| od -An -c' 2>&1 | tail -1" % TMP)
log("veto probe (should be DENIED): %s" % probe.replace(chr(10), " | "))
if "Permission denied" in probe:
    log("VETO RETURNED - full rollback verified")
else:
    log("[WARN] veto probe passed?!")
log("=== rollback done ===")
