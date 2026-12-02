#!/bin/bash
# run_experiment.sh — R3/R4 合规的单实验框架
# usage: run_experiment.sh <name> <timeout_s> <device_cmd...>
# 行为：记录前态(boot_id/uptime) -> 带超时执行 -> 记录后态 ->
#       若 boot_id 变化或设备掉线：轮询回线并自动抓 pstore/dmesg，落盘 dumps/<name>/
set -u
NAME="$1"; TMO="$2"; shift 2
R="/g/Brands/vivo/Y系列/y7s-adapt"
A="$R/scripts/y7adb.sh"; L="$R/scripts/devlock.sh"
OUT="$R/dumps/$NAME"; mkdir -p "$OUT"
stamp(){ date -u +%FT%TZ; }

pre_boot=$(MSYS_NO_PATHCONV=1 $L $A shell 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\r')
pre_up=$(MSYS_NO_PATHCONV=1 $L $A shell 'cat /proc/uptime' 2>/dev/null | tr -d '\r')
echo "[$(stamp)] name=$NAME pre_boot=$pre_boot pre_uptime=$pre_up" | tee "$OUT/experiment.log"

MSYS_NO_PATHCONV=1 timeout "$TMO" $L $A shell "$*" > "$OUT/run.out" 2>&1
rc=$?
echo "[$(stamp)] rc=$rc (124=timeout)" | tee -a "$OUT/experiment.log"
sed -n 1,80p "$OUT/run.out"

post_boot=$(MSYS_NO_PATHCONV=1 $L $A shell 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\r')
post_up=$(MSYS_NO_PATHCONV=1 $L $A shell 'cat /proc/uptime' 2>/dev/null | tr -d '\r')
echo "[$(stamp)] post_boot=$post_boot post_uptime=$post_up" | tee -a "$OUT/experiment.log"

if [ -z "$post_boot" ]; then
  echo "[$(stamp)] device offline — waiting up to 20min (R4)" | tee -a "$OUT/experiment.log"
  n=0
  while [ $n -lt 80 ]; do
    n=$((n+1)); sleep 15
    if MSYS_NO_PATHCONV=1 $A get-state >/dev/null 2>&1; then
      echo "[$(stamp)] back online after $((n*15))s" | tee -a "$OUT/experiment.log"; break
    fi
  done
  post_boot=$(MSYS_NO_PATHCONV=1 $L $A shell 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\r')
fi

if [ "$pre_boot" != "$post_boot" ] || [ "$rc" = "124" ]; then
  echo "[$(stamp)] state change detected — capturing forensics" | tee -a "$OUT/experiment.log"
  MSYS_NO_PATHCONV=1 $L $A shell 'ls -l /sys/fs/pstore/ 2>/dev/null' > "$OUT/pstore_list.txt" 2>&1
  for f in console-ramoops-0 console-ramoops pstore-console-0 dmesg-ramoops-0; do
    MSYS_NO_PATHCONV=1 timeout 120 $L $A shell "cat /sys/fs/pstore/$f 2>/dev/null" > "$OUT/$f.txt" 2>&1
    [ -s "$OUT/$f.txt" ] && echo "[$(stamp)] grabbed $f ($(wc -c < "$OUT/$f.txt") bytes)" | tee -a "$OUT/experiment.log"
  done
  MSYS_NO_PATHCONV=1 timeout 60 $L $A shell 'dmesg 2>/dev/null | tail -80' > "$OUT/dmesg_tail.txt" 2>&1
  MSYS_NO_PATHCONV=1 $L $A shell 'cat /proc/uptime' 2>/dev/null | tr -d '\r' > "$OUT/uptime_after.txt"
fi
echo "[$(stamp)] done rc=$rc" | tee -a "$OUT/experiment.log"
exit $rc
