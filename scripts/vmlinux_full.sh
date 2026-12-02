#!/bin/bash
# scripts/vmlinux_full.sh — y7s donor 树（linux-4.14.186 + 设备 config）全量 vmlinux 构建
# 的可复现封装（P1 交付，主机侧）。产出 build/linux-4.14.186/vmlinux + Module.symvers，
# 供 KSU 模块构建（scripts/ksu_build.sh）与结构体偏移量具（offsetof 量测）使用。
#
# 用法（MSYS2 bash）：
#   /g/y7s-build-env/msys64/usr/bin/bash.exe -lc \
#     '/g/Brands/vivo/Y系列/y7s-adapt/scripts/vmlinux_full.sh'
#
# 六个树补丁（scripts/patches/，全部围绕"Windows/MSYS2 + clang18 IAS + gcc16 宿主链"）：
#   0001 fixdep 吃 CR          —— Windows clang 写出 CRLF depfile，原版 fixdep 把 \r 当 token
#   0002 arch/arm64 Makefile   —— SKIP_VDSO_ASSEMBLY 开关（vdso_prepare 的跳板；本脚本在
#                                 0004 应用后用"不跳过"的 prepare 验证 vdso 真编得过）
#   0003 scripts/Makefile      —— SKIP_HOST_EXTRACT_CERT 开关（MSYS2 OpenSSL 4.x 无 ENGINE API）
#   0004 vdso gettimeofday.S    —— GNU as 关键字宏参数 → 位置参数（LLVM IAS 不支持前者）；
#                                 也可由 tools/vdso_ias_patch.py 对任意树重放
#   0005 aes-modes.S           —— GNU as 128 位字面量 → movz/movk+INS（IAS 拒收前者）
#   0006 certs/Makefile        —— SKIP_HOST_EXTRACT_CERT 时空 SYSTEM_TRUSTED_KEYS 落空列表
# 另有一个非补丁步骤：scripts/asn1_compiler.exe 复制出无扩展名副本——MSYS2 的 make
#   不做 ".exe 回退"（stat 层），而 crypto/%-asn1.c 把无扩展名路径当 prereq，缺它必炸
#   "没有规则可制作目标 crypto/rsapubkey-asn1.c"。
set -e
REPO=/g/Brands/vivo/Y系列/y7s-adapt
source "$REPO/build/buildenv.sh"
B="$REPO/build"
K="$B/linux-4.14.186"
LOG="$B/logs/25-vmlinux-full.log"

cd "$B"
echo "== vmlinux_full: $(date) ==" | tee -a "$LOG"

# 1) 树补丁（幂等：patch 已应用会自己说 "Reversed/skip"，不视为错误）
for p in "$REPO"/scripts/patches/*.patch; do
  echo "-- applying $(basename "$p")" | tee -a "$LOG"
  patch -p0 --forward -r "$B/patches/apply.log" < "$p" >> "$LOG" 2>&1 || {
    # --forward 对已应用的补丁返回 1 但无需失败；真失败时上面 tee 已留痕
    tail -2 "$B/patches/apply.log" | tee -a "$LOG"
  }
done

# 2) config（若没配过）
if [ ! -f "$K/.config" ]; then
  cp "$REPO/kernel/config_y7s.txt" "$K/.config"
  kmake -C "$K" olddefconfig 2>&1 | tee -a "$LOG"
fi

# 3) prepare（不带 SKIP：0004 之后 vdso_prepare 应该真的能过——这是对 IAS 补丁的
#    每次构建自检；失败=补丁没吃上）
kmake -C "$K" LOCALVERSION=-g42c8c426e-dirty SKIP_VDSO_ASSEMBLY= prepare 2>&1 | tee -a "$LOG"
[ -f "$K/include/generated/vdso-offsets.h" ] || { echo "FAIL: vdso-offsets.h 未生成" | tee -a "$LOG"; exit 1; }

# 4) hostprog 无扩展名副本（GNU make 用 readdir 缓存查 prereq，不做 ".exe 回退"；
#    MSYS2 的 cp 又会把无扩展名目标重映射回 .exe（"same file"/"File exists"），
#    只有 cmd 的 copy 能造出真副本。全类处理。）
( cd "$K/scripts" && for e in *.exe; do
    b="${e%.exe}"
    # 注意：MSYS2 的 stat 会把 $b 重映射到 $b.exe（永远"存在"），
    # find 走 readdir（真名）才可靠。
    if [ -f "$e" ] && [ -z "$(find . -maxdepth 1 -name "$b")" ]; then
      cmd //c "copy /Y $e $b" >/dev/null && echo "-- 无扩展名副本: scripts/$b" | tee -a "$LOG"
    fi
  done
  cd dtc && for e in *.exe; do
    b="${e%.exe}"
    if [ -f "$e" ] && [ -z "$(find . -maxdepth 1 -name "$b")" ]; then
      cmd //c "copy /Y $e $b" >/dev/null && echo "-- 无扩展名副本: scripts/dtc/$b" | tee -a "$LOG"
    fi
  done )

# 4b) NTFS 大小写折叠抢救：xt_TCPMSS.c / xt_TCPMSS.h（target 版）被 xt_tcpmss.c/.h
#     （match 版）覆盖，从 tarball 提取内容到不冲突的名字（Makefile 走 0008 组合对象）
if [ ! -f "$K/net/netfilter/xt_tcpmss_target.c" ]; then
  tar -xJf "$B/linux-4.14.186.tar.xz" -O linux-4.14.186/net/netfilter/xt_TCPMSS.c \
    > "$K/net/netfilter/xt_tcpmss_target.c"
  sed -i 's|#include <linux/netfilter/xt_TCPMSS.h>|/* y7s-adapt: NTFS 折叠，改用抢救副本 */\\n#include <linux/netfilter/xt_tcpmss_target_uapi.h>|' \
    "$K/net/netfilter/xt_tcpmss_target.c"
  echo "-- xt_tcpmss_target.c 已从 tarball 抢救" | tee -a "$LOG"
fi
if [ ! -f "$K/include/uapi/linux/netfilter/xt_tcpmss_target_uapi.h" ]; then
  tar -xJf "$B/linux-4.14.186.tar.xz" -O linux-4.14.186/include/uapi/linux/netfilter/xt_TCPMSS.h \
    > "$K/include/uapi/linux/netfilter/xt_tcpmss_target_uapi.h"
  echo "-- xt_tcpmss_target_uapi.h 已从 tarball 抢救" | tee -a "$LOG"
fi

# 5) 全量 vmlinux
kmake -C "$K" LOCALVERSION=-g42c8c426e-dirty -j4 vmlinux 2>&1 | tee -a "$LOG"
rc=${PIPESTATUS[0]}
echo "VMLINUX_RC=$rc" | tee -a "$LOG"
if [ -f "$K/vmlinux" ]; then
  ls -la "$K/vmlinux" | tee -a "$LOG"
  echo "== vmlinux 出炉 ==" | tee -a "$LOG"
else
  echo "== vmlinux 未生成（rc=$rc），查 $LOG ==" | tee -a "$LOG"
  exit 1
fi
