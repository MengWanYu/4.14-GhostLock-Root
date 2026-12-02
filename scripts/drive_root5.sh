#!/bin/bash
# drive_root5.sh — unattended driver: 3 consecutive validated chain5 roots.
# Per attempt: wait online (uptime>90) -> chain5 (up to 2 tries per boot)
# -> on ROOTED: host-validate uid=0 via rootd, grab pstore tail, snapshot
# device logs, deliberate reboot (fresh boot keeps every attempt honest).
# A panic mid-chain just costs the boot; the next attempt starts over.
# State file: dumps/drive_root5.state   Log: dumps/drive_root5.log
set -u
cd "$(dirname "$0")/.." || exit 1
export MSYS_NO_PATHCONV=1
LOG=dumps/drive_root5.log
STATE=dumps/drive_root5.state
: > "$LOG"
SUCC=0
ATT=0
FAILSTREAK=0
say() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }

adb_() { timeout "$1" scripts/devlock.sh scripts/y7adb.sh "${@:2}"; }

uptime_s() {
    adb_ 30 shell 'cut -d. -f1 /proc/uptime' 2>/dev/null | tr -dc '0-9'
}

wait_online() {
    local i u b
    rmdir /tmp/y7s-device.lock.d 2>/dev/null
    for i in $(seq 1 60); do
        u=$(uptime_s); u=${u:-0}
        if [ "$u" -gt 150 ] 2>/dev/null; then
            # uptime alone is NOT enough: attempt 2 (20261128) launched at
            # uptime 101 s while Android was still booting and every adb
            # step silently failed (c5.out never created, 11 min of empty
            # polls).  Require the framework to be up too.
            b=$(adb_ 30 shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')
            if [ "$b" = "1" ]; then say "online uptime=${u}s boot_completed=1"; return 0; fi
        fi
        sleep 15
    done
    return 1
}

run_chain() {  # 0=ROOTED 1=clean FAIL/launch-fail 2=panic 3=timeout
    local i out u sz dsz
    rmdir /tmp/y7s-device.lock.d 2>/dev/null
    adb_ 60 push scripts/chain5.sh /data/local/tmp/chain5.sh >/dev/null 2>&1
    adb_ 40 shell 'sed -i "s/\r$//" /data/local/tmp/chain5.sh' >/dev/null 2>&1
    # verify the push actually landed (a booting device silently drops adb
    # calls -- attempt 2 burned 11 minutes on a chain that never started)
    sz=$(wc -c < scripts/chain5.sh 2>/dev/null); sz=${sz:-0}
    dsz=$(adb_ 40 shell 'wc -c < /data/local/tmp/chain5.sh' 2>/dev/null | tr -dc '0-9')
    if [ -z "$dsz" ] || [ "$dsz" != "$sz" ]; then
        say "push verify failed (host=$sz dev=${dsz:-none})"
        return 1
    fi
    out=$(adb_ 40 shell 'rm -f /data/local/tmp/c5.out; setsid sh /data/local/tmp/chain5.sh > /data/local/tmp/c5.out 2>&1 < /dev/null & sleep 2; ls /data/local/tmp/c5.out; echo GO' 2>/dev/null)
    if ! echo "$out" | grep -q GO; then
        say "launch failed (no GO): $out"
        return 1
    fi
    sleep 68   # chain5's first 55 s are fork-free by design; stay quiet too
    local dead=0
    for i in $(seq 1 30); do
        out=$(adb_ 30 shell 'cat /data/local/tmp/c5.out 2>/dev/null' 2>/dev/null)
        if echo "$out" | grep -q ROOTED; then return 0; fi
        if echo "$out" | grep -q FAIL; then
            say "chain verdict: $(echo "$out" | grep FAIL | tail -1)"
            return 1
        fi
        u=$(uptime_s); u=${u:-999}
        if [ "$u" -lt 40 ] 2>/dev/null; then say "panic (uptime=${u}s)"; return 2; fi
        # keeper liveness: a healthy chain always has a resident g4y7s process;
        # two consecutive misses with no verdict = the chain was killed silently
        # (attempt 3 died <55 s in, c5.out empty) -> quick retry instead of an
        # 11-minute poll burn.
        if [ "$(adb_ 30 shell 'ps -A | grep -c g4y7s_w32' 2>/dev/null | tr -dc '0-9')" = "0" ]; then
            dead=$((dead+1))
            if [ "$dead" -ge 2 ]; then say "chain died silently (no keeper in ps)"; return 1; fi
        else
            dead=0
        fi
        sleep 10
    done
    return 3
}

snap() {  # snapshot the device-side chain logs for forensics
    local d="dumps/chain5-att$1" f
    mkdir -p "$d"
    for f in c5.out c5.log c5_check.log c5_swap.log c5_check.out c5_swap.out; do
        adb_ 40 shell "cat /data/local/tmp/$f" > "$d/$f" 2>/dev/null
        sed -i 's/\r$//' "$d/$f" 2>/dev/null
    done
}

validate_root() {
    local out
    out=$(Y7S_PREFIX=debug.y7sf timeout 120 python tools/y7s_rootd.py run "id" 2>/dev/null)
    say "rootd id: $out"
    echo "$out" | grep -q 'uid=0'
}

grab_pstore() {
    local tag="$1" f
    f="dumps/pstore/pstore-$tag-$(date +%Y%m%d-%H%M%S).txt"
    if Y7S_PREFIX=debug.y7sf timeout 900 python tools/y7s_rootd.py \
          tail /sys/fs/pstore/console-ramoops 16000 > "$f" 2>"$f.err"; then
        say "pstore: $f ($(wc -c < "$f") B)"
    else
        say "pstore grab FAILED: $f.err"
    fi
}

while :; do
    ATT=$((ATT+1))
    echo "ATT=$ATT SUCC=$SUCC FAILSTREAK=$FAILSTREAK $(date +%H:%M:%S)" > "$STATE"
    say "=== attempt $ATT (validated successes: $SUCC, fail streak: $FAILSTREAK)"
    if ! wait_online; then
        say "device not coming back; one reboot poke"
        adb_ 60 reboot >/dev/null 2>&1
        if ! wait_online; then say "GAVE UP: offline"; echo "GAVE-UP offline" >> "$STATE"; exit 5; fi
    fi
    say "bootreason=$(adb_ 30 shell getprop ro.boot.bootreason 2>/dev/null | tr -d '\r')"
    rc=1; tries=0
    while [ "$rc" -eq 1 ] && [ "$tries" -lt 2 ]; do
        tries=$((tries+1))
        say "chain try $tries on this boot"
        run_chain; rc=$?
    done
    if [ "$rc" -ne 0 ]; then
        snap "$ATT-fail" 2>/dev/null
        say "attempt $ATT failed (rc=$rc)"
        FAILSTREAK=$((FAILSTREAK+1)); SUCC=0
        if [ "$FAILSTREAK" -ge 8 ]; then
            say "GAVE UP: 8 attempts without progress"; echo "GAVE-UP 8fails" >> "$STATE"; exit 4
        fi
        u=$(uptime_s); u=${u:-999}
        if [ "$u" -gt 90 ] 2>/dev/null; then
            say "deliberate reboot for a clean boot"
            adb_ 60 reboot >/dev/null 2>&1
        fi
        continue
    fi
    snap "$ATT"
    if validate_root; then
        SUCC=$((SUCC+1)); FAILSTREAK=0
        say "attempt $ATT: ROOT VALIDATED (streak $SUCC/3)"
        grab_pstore "succ$SUCC-att$ATT"
        if [ "$SUCC" -ge 3 ]; then
            say "DONE: 3 consecutive validated successes"
            echo "DONE SUCC=3 ATT=$ATT $(date +%H:%M:%S)" > "$STATE"
            exit 0
        fi
        say "rebooting for the next round"
        adb_ 60 reboot >/dev/null 2>&1
    else
        say "attempt $ATT: daemon up but host validation failed -> fail"
        FAILSTREAK=$((FAILSTREAK+1)); SUCC=0
        adb_ 60 reboot >/dev/null 2>&1
    fi
done
