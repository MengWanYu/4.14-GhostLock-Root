#!/usr/bin/env python3
"""run-58L disk-truth verify + residue handling + full md5 gate.

The chain B write test (Permissive + veto patched) showed:
  wt5 write -> fsync EIO -> buffered readback == TESTPAT (!!!)
  restore   -> fsync EIO -> buffered readback == original
Both readbacks may have been PAGE-CACHE illusions. Crash #53 rebooted
the device -> page cache empty -> fresh reads are DISK TRUTH.

Red line 1 (zero residue) requires settling this NOW.

Bridge discipline (crash #52/#53 lessons): bridge is a consumable
(~dozens of RPCs). Keep this run compact: no pidhash (no holder/task
walk needed), slot probe 1030-first (PTE cleared after each use),
jitter-tolerant adb.

Sequence: anchors(tail) -> NOSUID clear -> Permissive(keep, user
directive) -> veto patch -> DISK TRUTH read tail 24575 -> restore if
testpat residue (verify via drop_caches+re-read) -> drop_caches ->
FULL-IMAGE md5 gate af325079 -> veto rollback (0xC1->0xDB) -> cleanup.
"""
import subprocess, time, re, os, sys

ADB = "C:/Users/<USER>/Desktop/platform-tools/adb"
ENV = dict(os.environ); ENV["MSYS_NO_PATHCONV"] = "1"
TMP = "/data/local/tmp"
CMD = TMP + "/mwysc2.cmd"
OUT = TMP + "/mwysc.out"
DLOG = TMP + "/g4_root_v221e.log"
HERE = os.path.dirname(os.path.abspath(__file__))
LOG = []
T0 = time.time()

IMG_BASE_STATIC = 0xFFFFFF8008080000
KVOFF_STATIC = 0xFFFFFF80098A56B8
BM_PTE_STATIC = 0xFFFFFF800A1E8000
SELINUX_STATE_STATIC = 0xFFFFFF80098A6900
STATE_PAGE_OFF = 0x900
STATE_EXPECT = 0x0001010101000100
VIVO_ATTRS = 0x68000000000F13
DRAM_LO, DRAM_HI = 0x40000000, 0x300000000
PTN_PAGE_STATIC = 0xFFFFFF80095A7000
VETO_QWORD_STATIC = 0xFFFFFF80095A7438
VETO_BYTE_OFF = 0x438
VETO_OLD_BYTE = 0xDB
VETO_NEW_BYTE = 0xC1
ORIG_Q = 0xD7DB00C3C2D3C300
X70_TASK_FILES_OFF = 0x818
X70_FILES_FDT_OFF = 0x20
X70_FDT_FD_OFF = 0x08

TAIL_BLOCK = 24575
TAIL_ORIG_MD5 = "9a75645fe18bfe9abb12d73e9f1de089"
TESTPAT_MD5 = "ab0c4089e5493ab8999fef88f4ee6307"
EXPECT_FULL_MD5 = "af325079d2d6486f848487a167a4fe32"

def log(s):
    line = "[%6.1fs] %s" % (time.time() - T0, s)
    print(line, flush=True); LOG.append(line)

def adb_shell(cmd, timeout=40, retries=3):
    last = ""
    for att in range(retries + 1):
        try:
            r = subprocess.run(
                [ADB, "shell", "input keyevent KEYCODE_SLEEP; " + cmd],
                capture_output=True, text=True, env=ENV, timeout=timeout)
            last = (r.stdout + r.stderr).strip()
            if "no devices" in last or last.lower().startswith("error:"):
                if att == retries:
                    return last
                time.sleep(4)
                continue
            return last
        except subprocess.TimeoutExpired:
            if att == retries:
                raise
            time.sleep(4)
    return last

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
        (tag, addr, val, out.replace(chr(10), " | ")[:140]))
    return ok

def root_chain(cmd):
    out = adb_shell("cd %s && ./t00l4 -c \"%s\" 2>&1 | tail -4" % (TMP, cmd),
                    timeout=120)
    log("  [root] %s" % out.replace(chr(10), " | ")[:220])
    return out

# ---------- S0 anchors (TAIL-based: log accumulates across boots!) ----------
out = adb_shell("grep 'shortcut task' %s | tail -1" % DLOG)
mt = re.search(r"shortcut task=(0x[0-9a-f]+)", out)
out2 = adb_shell("grep 'slide=' %s | tail -1" % DLOG)
ms = re.search(r"slide=(0x[0-9a-f]+)", out2)
out3 = adb_shell("grep 'SERVICE MODE' %s | tail -1" % DLOG)
mp = re.search(r"SERVICE MODE: pid=(\d+)", out3)
if not (mt and ms and mp):
    log("[ABORT] anchors missing: %r %r %r" % (out[:80], out2[:80], out3[:80]))
    sys.exit(2)
dtask = int(mt.group(1), 16)
SLIDE = int(ms.group(1), 16)
dpid = int(mp.group(1))
log("S0 daemon task=%#x pid=%d slide=%#x" % (dtask, dpid, SLIDE))

# ---------- S1 slot helper (probe 1030 first) ----------
def alloc_slot(page_va, tag):
    m = kr(KVOFF_STATIC, 8, "kvo %s" % tag)
    voff = m[0]
    pa = (page_va + SLIDE) - voff
    img_load_pa = (IMG_BASE_STATIC + SLIDE) - voff
    if img_load_pa != 0x40080000 or not (DRAM_LO <= pa < DRAM_HI):
        log("[ABORT] PA gates %s (kvo=%#x pa=%#x)" % (tag, voff, pa))
        sys.exit(6)
    SLOT = None
    for cand in (1030, 1031, 1032, 1033, 1034, 1035):
        cva = 0xFFFFFFBEFEC00000 - (cand << 12)
        cidx = (cva >> 12) & 0x1FF
        m = kr(BM_PTE_STATIC + 8 * cidx, 8, "ptec %s %d" % (tag, cand))
        if m and m[0] == 0 and SLOT is None:
            SLOT = cand
        if SLOT is not None:
            break
    if SLOT is None:
        log("[ABORT] no virgin slot"); sys.exit(8)
    sva = 0xFFFFFFBEFEC00000 - (SLOT << 12)
    spte = BM_PTE_STATIC + 8 * ((sva >> 12) & 0x1FF)
    return pa, sva, spte

# ---------- S2 NOSUID clear ----------
m = kr(dtask + X70_TASK_FILES_OFF, 8, "d files")
dfiles = m[0]
m = kr(dfiles + X70_FILES_FDT_OFF, 8, "d fdt")
dfdt = m[0]
m = kr(dfdt + X70_FDT_FD_OFF, 8, "d fdarr")
dfdarr = m[0]
m = kr(dfdarr + 8 * 4, 8, "d fd4")
dfile4 = m[0]
m = kr(dfile4 + 0x10, 16, "d f_path")
dmnt = m[0]
m = kr(dmnt, 0x20, "d vfsmnt")
flags_q = m[0x10]
log("S2 mount flags=%#x" % flags_q)
if flags_q & 1:
    if not kw(dmnt + 0x10, flags_q & ~1, "clear NOSUID"):
        sys.exit(21)
r = adb_shell("cd %s && ./t00l4 -c 'id' 2>&1 | head -1" % TMP)
log("S2 t00l4: %s" % r[:100])
if "euid=0" not in r:
    log("[ABORT] t00l4 not uid0"); sys.exit(22)

# ---------- S3 Permissive flip (keep for session) ----------
m = kr(SELINUX_STATE_STATIC, 8, "state")
state_q = m[0]
if state_q == STATE_EXPECT:
    pa, sva, spte = alloc_slot(SELINUX_STATE_STATIC, "perm")
    if not kw(spte, (pa & 0xFFFFFFFFF000) | VIVO_ATTRS, "plant perm"):
        sys.exit(9)
    m = kr(sva + STATE_PAGE_OFF, 8, "alias perm")
    if m[0] != state_q:
        kw(spte, 0, "clear mismatch"); sys.exit(10)
    if not kw(sva + STATE_PAGE_OFF, state_q & ~0x100, "flip perm"):
        kw(spte, 0, "clear"); sys.exit(11)
    kw(spte, 0, "clear perm slot")
    log("S3 -> Permissive (kept)")
else:
    log("S3 already permissive %#x" % state_q)

# ---------- S4 veto patch ----------
m = kr(VETO_QWORD_STATIC, 8, "veto precheck")
veto_now = (m[0] >> 48) & 0xFF
if veto_now == VETO_NEW_BYTE:
    log("S4 veto already patched (resume)")
else:
    pa, sva, spte = alloc_slot(PTN_PAGE_STATIC, "veto")
    if not kw(spte, (pa & 0xFFFFFFFFF000) | VIVO_ATTRS, "plant veto"):
        sys.exit(12)
    m_img = kr(VETO_QWORD_STATIC, 8, "img q")
    m_al = kr(sva + VETO_BYTE_OFF, 8, "alias q")
    if m_al[0] != m_img[0] or ((m_al[0] >> 48) & 0xFF) != VETO_OLD_BYTE:
        kw(spte, 0, "clear gate"); sys.exit(13)
    new_q = (m_al[0] & ~(0xFF << 48)) | (VETO_NEW_BYTE << 48)
    if not kw(sva + VETO_BYTE_OFF, new_q, "patch veto"):
        kw(spte, 0, "clear"); sys.exit(14)
    m_v = kr(VETO_QWORD_STATIC, 8, "verify veto")
    log("S4 veto=%#04x" % ((m_v[0] >> 48) & 0xFF))
    kw(spte, 0, "clear veto slot")

# ---------- S5 DISK TRUTH: read tail block (fresh boot cache empty) ----------
r = root_chain("dd if=/dev/block/sdc48 of=%s/tail_truth.bin bs=4096 "
               "skip=%d count=1 2>&1 | tail -1; md5sum %s/tail_truth.bin"
               % (TMP, TAIL_BLOCK, TMP))
mt2 = re.search(r"([0-9a-f]{32})", r)
truth = mt2.group(1) if mt2 else "?"
log("S5 DISK TRUTH tail md5 = %s" % truth)
if truth == TESTPAT_MD5:
    log("S5 *** TESTPAT RESIDUE ON DISK *** — S7 write LANDED (Permissive "
        "bypasses write lock!); restoring original now")
    r = root_chain("./wt5 %s/tail_orig.bin /dev/block/sdc48 %d"
                   % (TMP, TAIL_BLOCK))
    time.sleep(2)
    r = root_chain("echo 3 > /proc/sys/vm/drop_caches; sync; "
                   "dd if=/dev/block/sdc48 of=%s/tail_v2.bin bs=4096 "
                   "skip=%d count=1 2>&1 | tail -1; md5sum %s/tail_v2.bin"
                   % (TMP, TAIL_BLOCK, TMP))
    mv2 = re.search(r"([0-9a-f]{32})", r)
    v2 = mv2.group(1) if mv2 else "?"
    log("S5 restore DISK TRUTH = %s %s" %
        (v2, "RESTORED" if v2 == TAIL_ORIG_MD5 else "STILL WRONG!"))
    if v2 != TAIL_ORIG_MD5:
        log("[ABORT] restore failed — residue remains"); sys.exit(30)
elif truth == TAIL_ORIG_MD5:
    log("S5 tail = ORIGINAL — chain B readbacks were PAGE-CACHE ILLUSIONS; "
        "no residue")
else:
    log("S5 tail md5 UNKNOWN STATE: %s — investigate!" % truth)
    sys.exit(31)

# ---------- S6 FULL-IMAGE md5 gate (true disk: after drop_caches) ----------
root_chain("echo 3 > /proc/sys/vm/drop_caches")
r = root_chain("dd if=/dev/block/sdc48 of=%s/boot_58l_gate.img bs=4096 "
               "count=24576 2>&1 | tail -1; md5sum %s/boot_58l_gate.img"
               % (TMP, TMP))
mg = re.search(r"([0-9a-f]{32})", r)
gate = mg.group(1) if mg else "?"
log("S6 FULL-IMAGE md5 gate = %s %s" %
    (gate, "PASS — ZERO RESIDUE PROVEN" if gate == EXPECT_FULL_MD5
     else "FAIL"))
if gate != EXPECT_FULL_MD5:
    sys.exit(32)

# ---------- S7 veto rollback ----------
pa, sva, spte = alloc_slot(PTN_PAGE_STATIC, "rb")
if not kw(spte, (pa & 0xFFFFFFFFF000) | VIVO_ATTRS, "plant rb"):
    sys.exit(33)
m_al = kr(sva + VETO_BYTE_OFF, 8, "alias rb")
q = m_al[0]
if ((q >> 48) & 0xFF) == VETO_NEW_BYTE:
    kw(sva + VETO_BYTE_OFF, ORIG_Q, "rollback veto")
m_v = kr(VETO_QWORD_STATIC, 8, "verify rb")
vb = (m_v[0] >> 48) & 0xFF
log("S7 veto byte=%#04x %s" %
    (vb, "RESTORED" if vb == VETO_OLD_BYTE else "CHECK!"))
kw(spte, 0, "clear rb slot")
if vb != VETO_OLD_BYTE:
    sys.exit(34)

# ---------- S8 cleanup ----------
root_chain("rm -f %s/tail_truth.bin %s/tail_v2.bin %s/tail_rb.bin "
           "%s/boot_58l_gate.img %s/pstore_pull_58l.log" %
           (TMP, TMP, TMP, TMP, TMP))
log("S8 temp cleaned (tail_orig.bin kept as field evidence)")
log("S8 getenforce: %s (Permissive kept per user directive)" %
    adb_shell("getenforce"))

with open(os.path.join(HERE, "run58l_disktruth.log"), "w",
          encoding="utf-8") as f:
    f.write("\n".join(LOG) + "\n")
log("=== run-58L disk truth done ===")
