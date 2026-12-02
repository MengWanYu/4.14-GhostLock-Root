#!/bin/bash
# build/rebuild.sh — y7s 4.14.186 外部模块构建环境一键重建
# 必须在 MSYS2 的 bash 里执行：
#   /g/y7s-build-env/msys64/usr/bin/bash.exe -lc '/g/Brands/vivo/Y系列/y7s-adapt/build/rebuild.sh'
set -e
cd "$(dirname "$0")"
source buildenv.sh
[ -f linux-4.14.186/Makefile ] || { echo "缺少 build/linux-4.14.186 源码树（先解包 linux-4.14.186.tar.xz）"; exit 1; }

cp ../kernel/config_y7s.txt linux-4.14.186/.config
kmake -C linux-4.14.186 olddefconfig
# 注意：kernel.release 是 prepare 时生成的，LOCALVERSION 必须同时给 modules_prepare
kmake -C linux-4.14.186 LOCALVERSION=-g42c8c426e-dirty modules_prepare

# 目标核的 Module.symvers 还没生成；给 modpost 一个最小 dump，让它做未定义符号检查
printf "0x00000000\tprintk\tvmlinux\tEXPORT_SYMBOL\n0x00000000\tmodule_layout\tvmlinux\tEXPORT_SYMBOL\n" \
  > linux-4.14.186/Module.symvers

kmake -C linux-4.14.186 LOCALVERSION=-g42c8c426e-dirty M="$PWD/smoketest" modules
echo "OK -> $PWD/smoketest/hello.ko"
strings smoketest/hello.ko | grep '^vermagic='
