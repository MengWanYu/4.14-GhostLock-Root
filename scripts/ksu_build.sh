#!/bin/bash
# scripts/ksu_build.sh — KernelSU-main 的 y7s(4.14.186-g42c8c426e-dirty) out-of-tree LKM
# 可复现构建管线（P1 交付）。只做主机侧，不碰设备。
#
# 用法（必须在 MSYS2 的 bash 里跑，工具链前提同 build/rebuild.sh）：
#   /g/y7s-build-env/msys64/usr/bin/bash.exe -lc \
#     '/g/Brands/vivo/Y系列/y7s-adapt/scripts/ksu_build.sh'
#
# 可选环境变量：
#   KSU_Y7S_NO_TP=0   保留 sys_enter tracepoint 路径（上游原教旨形态；
#                     设备内核 FTRACE_SYSCALLS 未开，这样编出的 .ko 装载
#                     时会 unknown symbol __tracepoint_sys_enter —— 仅用于
#                     对照证明缺口，默认走摘除形态）
#   KSU_Y7S_SHH=0x…   security_hook_heads 的设备静态地址（默认值来自
#                     notes/AGENTLOG-host-ksu-20261128.md 的推导，改它即可实验）
#
# 产物：
#   build/ksu-src/kernelsu.ko          原始模块（vermagic 对齐设备）
#   build/ksu-src/kernelsu-y7s.ko      modpatch 后（--junk + --shift 0x150→0x160）
#   build/logs/26-ksu-build.log        构建全程日志
set -e

REPO=/g/Brands/vivo/Y系列/y7s-adapt
source "$REPO/build/buildenv.sh"

KDIR="$REPO/build/linux-4.14.186"
SRC="$REPO/build/ksu-src"
LOG="$REPO/build/logs/26-ksu-build.log"
# MSYS2 构建环境内自带 python（/usr/bin/python，msys 包；若新环境没有：
#   pacman -S --noconfirm python）。不要依赖 Windows 侧 python——本机
#   AppData 里的那份在沙盒视图下不可见，实测踩坑。
PY=python

# ---- koreloc：security_hook_heads（数据符号，kallsyms 查不到）----
# 推导（依据见 notes/AGENTLOG-host-ksu-20261128.md §koreloc，双点交叉验证）：
#   设备 &security_hook_heads.file_open        = 0xffffff80097ee4b0
#     ← security_file_open@0xffffff8008418c98 的 adrp(0xffffff80097ee000)+add(0x4b0)
#   设备 &security_hook_heads.bprm_check_sec   = 0xffffff80097ee100
#     ← security_bprm_check@0xffffff8008417100 的 adrp(0xffffff80097ee000)+add(0x100)
#   donor offsetof(file_open)=0x4a0 / offsetof(bprm_check_security)=0xf0
#     ← donor vmlinux: security_hook_heads@0xffffff8008a78310 与
#       donor security_file_open/security_bprm_check 反汇编之差
#   两点差分 donor==device（file_open−bprm = 0x3b0 两侧一致）→ 结构布局等价成立
#   ⇒ 设备 security_hook_heads = 0xffffff80097ee4b0 - 0x4a0 = 0xffffff80097ee100 - 0xf0
#                                = 0xffffff80097ee010（两条独立推导同值）
SHH_DEFAULT=0xffffff80097ee010
SHH=${KSU_Y7S_SHH:-$SHH_DEFAULT}
NO_TP=${KSU_Y7S_NO_TP:-1}

echo "== ksu_build: SHH=$SHH NO_TP=$NO_TP ==" | tee "$LOG"

# 1) 新拷贝 + 4.14 兼容补丁（refs/ 原件不动）
rm -rf "$SRC"
cp -r "$REPO/refs/KernelSU-main/kernel" "$SRC"
"$PY" "$REPO/tools/ksu_414_patch.py" "$SRC" 2>&1 | tee -a "$LOG"
if [ "${PIPESTATUS[0]}" != "0" ]; then
  echo "FAIL: ksu_414_patch 有锚点未命中（上面有 FAILED 清单）" | tee -a "$LOG"
  exit 1
fi

# 2) 编模块（驱动 make，不走 KSU 自带 Makefile——它结尾的
#    compile_commands.json 目标 4.14 没有，会假错收尾）
TPFLAG=()
[ "$NO_TP" = "1" ] && TPFLAG=(KSU_Y7S_NO_SYSCALL_TP=1)
kmake -C "$KDIR" LOCALVERSION=-g42c8c426e-dirty "${TPFLAG[@]}" \
  KSU_Y7S_KORELOC_SHH="$SHH" KSU_GIT_VERSION=2525 KSU_GIT_VERSION_VALID=y \
  KSU_EXPECTED_HASH=c1ceb9338fa240661e565603561d604652eabc6d06ee198eae382f3f66a14800 \
  M="$SRC" -j4 modules 2>&1 | tee -a "$LOG"

KO="$SRC/kernelsu.ko"
[ -f "$KO" ] || { echo "FAIL: 没编出 kernelsu.ko" | tee -a "$LOG"; exit 1; }
echo "== kernelsu.ko 出炉: $(stat -c%s "$KO") bytes ==" | tee -a "$LOG"

# 3) vermagic 自检（必须与设备逐字节一致）
"$NDKBIN/llvm-readelf" -p .modinfo "$KO" 2>/dev/null | grep vermagic | tee -a "$LOG" || true

# 4) 未定义符号 vs donor vmlinux 逐项核对（check_symbol 的等价物；上游
#    check_symbol 还要求 __versions 为空，与 MODVERSIONS=y 的现实冲突，
#    设备侧以 modpatch --junk 管线为准——on-device 已验证）
if [ -f "$KDIR/vmlinux" ]; then
  "$NDKBIN/llvm-nm" -u "$KO" | awk '{print $2}' | sort -u > "$SRC/undef.txt"
  "$NDKBIN/llvm-nm" --defined-only "$KDIR/vmlinux" | awk '{print $3}' | sort -u > "$SRC/vmlinux_syms.txt"
  echo "== 未定义符号 $(wc -l < "$SRC/undef.txt") 个，缺失于 donor vmlinux 的: ==" | tee -a "$LOG"
  comm -23 "$SRC/undef.txt" "$SRC/vmlinux_syms.txt" | tee -a "$LOG" || true
else
  echo "（donor vmlinux 不存在，跳过符号核对）" | tee -a "$LOG"
fi

# 5) modpatch 管线：__versions 改名绕 CRC 查表 + struct module.init 搬家
#    （donor init 在 0x150，厂商内核在 0x160，见 MODULE-LOAD-PIPE 笔记 §7）
"$PY" "$REPO/tools/modpatch.py" --list "$KO" | head -20 | tee -a "$LOG" || true
"$PY" "$REPO/tools/modpatch.py" --junk "$KO" "$SRC/kernelsu-j.ko" 2>&1 | tee -a "$LOG"
"$PY" "$REPO/tools/modpatch.py" --shift "$SRC/kernelsu-j.ko" "$SRC/kernelsu-y7s.ko" 0x150 0x160 2>&1 | tee -a "$LOG"
echo "== 完成: $SRC/kernelsu-y7s.ko ==" | tee -a "$LOG"
