#!/bin/bash
# build/buildenv.sh — y7s / linux-4.14.186 out-of-tree 模块构建环境（本机 Windows · MSYS2）
#
# 用法（必须在 MSYS2 的 bash 里 source，Git Bash 缺少 make/gcc）：
#   /g/y7s-build-env/msys64/usr/bin/bash.exe -lc \
#     'cd /g/Brands/vivo/Y系列/y7s-adapt/build && source buildenv.sh && kmake -C linux-4.14.186 modules_prepare'
#
# 关键事实（实测）：
#  - 本机原无 make/gcc/git-bash 无头文件 → 用 msys2-base(USTC) + pacman 装 make/gcc/bc 作宿主工具链
#  - NDK r27c clang 只能编目标，kbuild 的宿主工具(fixdep/modpost/kconfig/dtc)必须走 HOSTCC=gcc(msys)
#  - 4.14 主线 **没有** LLVM=1 支持；且 CC 等变量必须从命令行传入（Makefile 里 CC = $(CROSS_COMPILE)gcc
#    会覆盖环境变量），所以这里用 KVAR 数组统一注入。

export MSYSTEM=MINGW64
NDKBIN=/g/ndk/android-ndk-r27c/toolchains/llvm/prebuilt/windows-x86_64/bin
export PATH="$NDKBIN:/usr/bin:/mingw64/bin:/usr/local/bin:/bin"

export ARCH=arm64
export CROSS_COMPILE=aarch64-linux-gnu-
export KBUILD_BUILD_USER=y7s
export KBUILD_BUILD_HOST=buildbox

# 传给 make 的“命令行”变量（环境变量会被顶层 Makefile 覆盖，必须走命令行）
KVAR=(
  ARCH=arm64
  CROSS_COMPILE=aarch64-linux-gnu-
  # 4.14 顶层 Makefile L481 有一段 "ifeq ($(cc-name),clang)"：只要 CC 是 clang 就强加
  #   --target=<CROSS_COMPILE去掉结尾横线> --prefix= --gcc-toolchain=/ -no-integrated-as
  #   -Werror=unknown-warning-option
  # 本机没有 aarch64 GNU binutils（没有 aarch64-linux-gnu-as），-no-integrated-as 直接报废编译
  # （实测报错见 logs/02b-modules_prepare.log：prepare-compiler-check 失败）。
  # 用 cc-name=gcc 跳过这两条 clang 专用假设，让 clang 走自带集成汇编器（LLVM 官方 LLVM=1 模式同义）。
  cc-name=gcc
  # 4.14 vdso 的 .S 用了 GNU as 的 keyword macro 参数，LLVM 集成汇编器不支持（本机无 aarch64-as）。
  # 打点：arch/arm64/Makefile 里 prepare 目标加了 $(if $(SKIP_VDSO_ASSEMBLY),,vdso_prepare) 开关。
  SKIP_VDSO_ASSEMBLY=1
  SKIP_HOST_EXTRACT_CERT=1
  CC="clang --target=aarch64-linux-gnu"
  LD=ld.lld
  AR=llvm-ar
  NM=llvm-nm
  OBJCOPY=llvm-objcopy
  OBJDUMP=llvm-objdump
  STRIP=llvm-strip
  READELF=llvm-readelf
  HOSTCC=gcc
  HOSTCXX=g++
  HOSTLD=ld
)

kmake() { make "${KVAR[@]}" "$@"; }
