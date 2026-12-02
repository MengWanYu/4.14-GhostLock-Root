#!/bin/bash
# drive_root16.sh — unattended driver for chain16 (zero-arithmetic recipe).
# Same loop as drive_root5 v3 with: chain16+tag (unique per-attempt logs),
# liveness grep fixed to 'y7s[0-9]' (the keeper leader's comm after prctl —
# the old 'g4y7s_w32' pattern never matched and caused a false "chain died"
# verdict + a double-chain overlap), and a panic-safe snapshot of every
# c16_<tag>.* file after each attempt (nothing is wiped on device anymore).
set -u
cd "$(dirname "$0")/.." || exit 1
export MSYS_NO_PATHCONV=1
LOG=dumps/drive_root16.log
STATE=dumps/drive_root16.state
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
            b=$(adb_ 30 shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')
            if [ "$b" = "1" ]; then say "online uptime=${u}s boot_completed=1"; return 0; fi
        fi
        sleep 15
    done
    return 1
}

run_chain() {  # $1=tag; 0=ROOTED 1=clean FAIL 2=panic 3=timeout
    local tag="$1" i out u sz dsz
    rmdir /tmp/y7s-device.lock.d 2>/dev/null
    adb_ 60 push scripts/chain16.sh /data/local/tmp/chain16.sh >/dev/null 2>&1
    adb_ 40 shell 'sed -i "s/\r$//" /data/local/tmp/chain16.sh' >/dev/null 2>&1
    sz=$(tr -d '\r' < scripts/chain16.sh 2>/dev/null | wc -c); sz=${sz:-0}
    dsz=$(adb_ 40 shell 'wc -c < /data/local/tmp/chain16.sh' 2>/dev/null | tr -dc '0-9')
    if [ -z "$dsz" ] || [ "$dsz" != "$sz" ]; then
        say "push verify failed (host=$sz dev=${dsz:-none})"
        return 1
    fi
    out=$(adb_ 40 shell "rm -f /data/local/tmp/c16_$tag.out; setsid sh /data/local/tmp/chain16.sh $tag > /data/local/tmp/c16_$tag.out 2>&1 < /dev/null & sleep 2; ls /data/local/tmp/c16_$tag.out; echo GO" 2>/dev/null)
    if ! echo "$out" | grep -q GO; then
        say "launch failed (no GO): $out"
        return 1
    fi
    sleep 68   # chain16's first 55 s are fork-free by design; stay quiet too
    local dead=0
    for i in $(seq 1 30); do
        out=$(adb_ 30 shell "cat /data/local/tmp/c16_$tag.out 2>/dev/null" 2>/dev/null)
        if echo "$out" | grep -q ROOTED; then return 0; fi
        if echo "$out" | grep -q FAIL; then
            say "chain verdict: $(echo "$out" | grep FAIL | tail -1)"
            return 1
        fi
        u=$(uptime_s); u=${u:-999}
        if [ "$u" -lt 40 ] 2>/dev/null; then say "panic (uptime=${u}s)"; return 2; fi
        # keeper liveness: the --uid0 keeper renames its leader comm to
        # "y7s<pid>" (prctl at startup), so match that; two consecutive
        # misses with no verdict = the chain died silently -> quick retry.
        if [ "$(adb_ 30 shell "ps -A | grep -cE 'y7s[0-9]|i7rootd'" 2>/dev/null | tr -dc '0-9')" = "0" ]; then
            dead=$((dead+1))
            if [ "$dead" -ge 2 ]; then say "chain died silently (no keeper in ps)"; return 1; fi
        else
            dead=0
        fi
        sleep 10
    done
    return 3
}

snap() {  # $1=att, $2=tag — pull every c16_<tag>.* file
    local d="dumps/chain16-att$1" f
    mkdir -p "$d"
    for f in marks out keep.log chk.log chk.out cred.log cred.out swtst.log swtst.out rb.log rb.out swap.log swap.out swap2.log swap2.out; do
        adb_ 40 shell "cat /data/local/tmp/c16_$2.$f" > "$d/c16_$2.$f" 2>/dev/null
        sed -i 's/\r$//' "$d/c16_$2.$f" 2>/dev/null
    done
}

validate_root() {
    local out upid st
    out=$(Y7S_PREFIX=debug.y7sf timeout 120 python tools/y7s_rootd.py run "id" 2>/dev/null)
    say "rootd id: $out"
    if echo "$out" | grep -q 'uid=0'; then return 0; fi
    # fallback: the daemon PROCESS is alive with uid 0 — the flip renames the
    # leader to i7rootd (the property channel is a separate open problem).
    upid=$(adb_ 30 shell "ps -A | grep i7rootd | awk '{print \$2}'" 2>/dev/null | tr -dc '0-9')
    if [ -n "$upid" ]; then
        st=$(adb_ 30 shell "grep '^Uid' /proc/$upid/status" 2>/dev/null | tr -d '\r')
        say "i7rootd pid=$upid $st"
        case "$st" in Uid:*0?0*) return 0;; esac
    fi
    return 1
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
        TAG="a${ATT}t${tries}"
        say "chain try $tries (tag $TAG)"
        run_chain "$TAG"; rc=$?
        snap "$ATT" "$TAG" 2>/dev/null
    done
    if [ "$rc" -ne 0 ]; then
        say "attempt $ATT failed (rc=$rc)"
        FAILSTREAK=$((FAILSTREAK+1)); SUCC=0
        if [ "$FAILSTREAK" -ge 8 ]; then
            say "GAVE UP: 8 attempts without progress"; echo "GAVE-UP 8fails" >> "$STATE"; exit 4
        fi
        u=$(uptime_s); u=${u:-999}
        if [ "$u" -gt 150 ] 2>/dev/null; then
            say "deliberate reboot for a clean boot"
            adb_ 60 reboot >/dev/null 2>&1
        fi
        continue
    fi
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
