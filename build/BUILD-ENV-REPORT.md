# BUILD-ENV-REPORT — y7s(4.14.186) 外部模块(out-of-tree)构建环境交付

- 生成时间：2026-11-27（本机时钟 UTC+8）
- 仓库：`G:/Brands/vivo/Y系列/y7s-adapt`
- 目标内核：`4.14.186-g42c8c426e-dirty` arm64（原厂 clang 11.0.1 / r383902 构建）
- **本任务全程没有接触设备**：没有任何 adb 调用、没有 `devlock.sh`（不需要）、没有 mtkclient/fastboot/刷写。
  SAFETY R1/R2/R6 自然满足；所有产物都在本机 `build/` 下。

---

## 0. 验收对照

| 验收项 | 结果 | 证据（落盘文件） |
|---|---|---|
| `build/linux-4.14.186` 存在 | ✅ 65,502 文件 / 5,112 目录 | `build/logs/19-tar-listing.txt`（源包 65,662 条目） |
| 含 `include/generated/autoconf.h` | ✅ 37,700 B，sha256 `2d901e0c345cb58cb93611694a9cc60ca9e70140d670791ce219fb4ba3786b00` | `build/logs/20-env-versions.log` |
| `hello.ko` 编出 | ✅ `build/smoketest/hello.ko` 29,752 B，sha256 `9a9ab12d4db52580a8da57b850ad5ed4c572cfbdd6e04e9c5ce07922fbe5deaf` | `build/logs/17-final-hello-inspect.log` |
| `.ko` 含 `.modinfo` + vermagic | ✅ `.modinfo` 0xD7 字节；vermagic = `4.14.186-g42c8c426e-dirty SMP preempt mod_unload modversions aarch64`（**与目标核逐字节一致**） | 同上 + `build/logs/16-target-vermagic-from-elf.log` |
| 报告落盘 | ✅ 本文件 | — |

> 一步未跳过；每一步的原始 stdout/stderr 都在 `build/logs/` 里，报告只引用、不复述。

---

## 1. 本机环境实况（第一道坎：这台机器原本没有 make / gcc）

| 需求 | 原机实测 | 处置 |
|---|---|---|
| GNU make | ❌（`which make` → not found；Git Bash 不带） | 装 MSYS2 |
| 宿主 C 编译器（kbuild 的 `fixdep`/`modpost`/`kconfig` 都要） | ❌（无 gcc/cc/clang on PATH；VS2022 的 cl 没有 POSIX 头文件，编不了 kbuild 宿主工具） | 装 MSYS2 gcc |
| arm64 交叉编译器 | ❌（无 `aarch64-linux-gnu-gcc`、无 aarch64 binutils） | NDK r27c clang（任务指定） |
| Linux 环境 | ❌ WSL 已安装但**无任何发行版**；无 Docker/Podman | 不用 WSL：全程 Windows 原生 + MSYS2 |

安装方式（可复现，装在仓外 `G:/y7s-build-env`，不污染仓库）：

```bash
mkdir -p /g/y7s-build-env && cd /g/y7s-build-env
curl -L --retry 3 -o msys2-base.tar.xz \
  https://mirrors.ustc.edu.cn/msys2/distrib/x86_64/msys2-base-x86_64-20261120.tar.xz   # 41,468,308 B
tar -xJf msys2-base.tar.xz                                                             # -> /g/y7s-build-env/msys64
# 把 /etc/pacman.d/mirrorlist.{msys,mingw32,mingw64,ucrt64,clang64} 改成 USTC：
#   msys  : Server = https://mirrors.ustc.edu.cn/msys2/msys/$arch
#   mingw*: Server = https://mirrors.ustc.edu.cn/msys2/mingw/$repo
MSYSTEM=MINGW64 /g/y7s-build-env/msys64/usr/bin/bash.exe -lc \
  'pacman -S --noconfirm --needed make gcc bc diffutils openssl-devel'
```

版本清单（`build/logs/20-env-versions.log`）：

| 组件 | 版本 |
|---|---|
| MSYS2 | `MINGW64_NT-10.0-19045 ... 3.6.12-50c44b7c.x86_64`，base 20261120 |
| make | GNU Make 4.4.1 |
| HOSTCC | gcc (GCC) 16.2.0（MSYS/POSIX 目标，能编 kbuild 宿主工具） |
| bc | 1.08.2（`kernel/time/timeconst.bc` 需要） |
| OpenSSL | 4.1.0-1（**注意**：ENGINE API 已删除，见 §4 坑 4） |
| 目标 CC | NDK r27c `clang.exe` = Android (12470979, based on r522817c) clang 18.0.3，`Target: x86_64-w64-windows-gnu` |
| 目标 LD/AR/NM/OBJCOPY/OBJDUMP/STRIP/READELF | LLD 18.0.3 / llvm-ar / llvm-nm / llvm-objcopy / llvm-objdump / llvm-strip / llvm-readelf |

---

## 2. 步骤 1：下载 / 校验 / 解包

```bash
cd /g/Brands/vivo/Y系列/y7s-adapt && mkdir -p build && cd build
curl -L --retry 3 -o linux-4.14.186.tar.xz \
  https://mirrors.ustc.edu.cn/kernel.org/linux/kernel/v4.x/linux-4.14.186.tar.xz
sha256sum linux-4.14.186.tar.xz            # -> build/sha256-download.txt
curl -s https://mirrors.ustc.edu.cn/kernel.org/linux/kernel/v4.x/sha256sums.asc \
  | grep linux-4.14.186.tar.xz             # -> build/sha256-official.txt（kernel.org 官方摘要）
tar -xJf linux-4.14.186.tar.xz             # 约 4~6 分钟（Windows 文件系统 + 杀软扫描）
```

结果：

| 项 | 值 |
|---|---|
| 字节数 | **101,287,080**（与预期一致） |
| sha256 | `445b426181005b157a0cd33d663ed61a73c32c669772e066bb30291c6775a260` |
| 官方 sha256（kernel.org `sha256sums.asc`） | 同上，**逐字符一致** → 校验通过 |
| 解包产物 | `build/linux-4.14.186`（65,502 文件 / 5,112 目录 / 903 MB） |
| 源包条目 | 65,662（`build/logs/19-tar-listing.txt`，0 条 stderr） |

**已知无损偏差**：Git-Bash 的 tar 在没有符号链接权限时无法创建源码包里的 32 个符号链接条目
（全部列表见 `build/logs/21-symlinks-in-tarball.txt`，解包时有 13 条 `Cannot open: File exists` 到 stderr）。
它们是：`Documentation/Changes`、`arch/arm/boot/dts/sun8i-*` 别名、`arch/arm64/boot/dts/arm/vexpress-v2m-rs1.dtsi`、
`include/dt-bindings/input/linux-event-codes.h`、`scripts/dtc/include-prefixes/*`（21 个）、
`tools/testing/selftests/powerpc/*`。**与 arm64 外部模块编译无关**（只影响 dtbs/uapi/selftests）；
`scripts/dtc/include-prefixes/*` 目录内容实测完整（含 Makefile 与 .dts）。
若以后要编 dtbs，用 MSYS2 的 tar（能建真 symlink）重新解包即可。

---

## 3. 步骤 2：目标 config → `.config` + olddefconfig

```bash
cd /g/Brands/vivo/Y系列/y7s-adapt/build
cp ../kernel/config_y7s.txt linux-4.14.186/.config     # md5 94413a44e788e0d30a71bb9c6fb6dcf2，两边一致
cd linux-4.14.186 && make ARCH=arm64 olddefconfig      # 宿主 gcc，无需交叉器
```

- 原始输出：`build/logs/01-olddefconfig.log`，`rc=0`（只有 gcc 16 的 `-Wchar-subscripts` 之类的告警）
- 行数：**5,362 → 4,243**；符号数：**4,318 → 3,319**

### 3.1 与目标内核 config 的差异计数（olddefconfig 的代价）

| 类别 | 数量 | 明细文件 |
|---|---|---|
| **丢弃**（目标有、4.14 主线 Kconfig 没有 → olddefconfig 直接删） | **1,015** | `build/config-diff-dropped.txt` |
| ↳ 其中在目标核里**本来是启用**的（`=y`/`=m`/字符串） | **456** | `build/config-diff-dropped-enabled.txt` |
| **新增**（4.14 主线有、目标 config 没写 → olddefconfig 补录） | **16** | `build/config-diff-added.txt` |
| **改值**（两边都有但值不同） | **9** | `build/config-diff-changed.txt` |

`olddefconfig` 结果另存一份：`build/config-olddefconfig.txt`（sha256 `ea98ce0f2ae05c231db83298c3a13134f56cb23b58560270924fbb9a4d04f5a7`，与树内 `.config` 相同）。

**9 个改值项（都要记账，其中 2 个值得警惕）**

| 符号 | 目标 → 本树 | 影响 |
|---|---|---|
| `CONFIG_DEBUG_FS` | n → **y** | olddefconfig 把 debugfs 打开（依赖关系变化导致默认值生效）；不影响模块 ABI，但会改变内核符号集 |
| `CONFIG_KALLSYMS_BASE_RELATIVE` | n → **y** | 只影响内核 kallsyms 编码方式（kallsyms_lookup_name 内部），与本模块 ABI 无关，但**若做 kallsyms 静态解析必须记住目标核是 n** |
| `CONFIG_MFD_CORE` | y → n | vendor MFD 依赖树塌陷所致 |
| `CONFIG_SYSTEM_DATA_VERIFICATION` | y → n | 与 §4 坑 4 同源（证书链） |
| `CONFIG_FB_CFB_COPYAREA / FILLRECT / IMAGEBLIT` | y → n | 显示路径，与模块无关 |
| `CONFIG_THERMAL_DEFAULT_GOV_STEP_WISE` / `CONFIG_THERMAL_GOV_STEP_WISE` | n → y | 主线默认值补入 |

**16 个新增项**：`ANON_INODES=y`、`ARCH_WANTS_UBSAN_NO_NULL=n`、`GCOV_KERNEL=n`、`LKDTM=n`、`SW_SYNC=n`、
`ION_{SYSTEM,CHUNK,CARVEOUT}_HEAP=n`、`{BLK,CFG80211,CMA,FAULT_INJECTION,GENERIC_IRQ,L2TP,USB_GADGET}_*DEBUGFS=n`、
`IRQ_DOMAIN_DEBUG=n`（除 `ANON_INODES` 外都是"未设"，纯补录）。

**丢弃项里 ABI 相关的高危样本（完整表见 `config-diff-dropped-enabled.txt`）**：
`CONFIG_ARCH_MTK_PROJECT="k68v1_64"`、`CONFIG_ARM64_TAGGED_ADDR_ABI=y`、`CONFIG_ARCH_MTK_PROTO`、
`CONFIG_ARM_MTK_CPUIDLE=y`、`CONFIG_MTK_*`、`CONFIG_BBK_*`（指纹）、`CONFIG_ACCDET_*`（音频）、
`CONFIG_ANDROID_BINDERFS=y`、`CONFIG_ARCH_SUPPORTS_{LTO_CLANG,THINLTO,SHADOW_CALL_STACK,SPECULATIVE_PAGE_FAULT}=y`、
`CONFIG_ARM64_ERRATUM_1542418=y` 等。
→ **结论：这棵树编出来的 `struct` 布局/符号集是"主线 4.14.186 + 厂商 config 的交集"，不等于目标 vmlinux。**
任何直接碰 `task_struct`/`cred`/`seccomp`/`mm_struct` 的模块，都必须先做偏移自校验（§7-C）。

---

## 4. 步骤 3：`modules_prepare`（任务里给的 `LLVM=1` 形态不可用，实测结论如下）

### 4.1 `LLVM=1` 在 4.14 上不存在

```bash
cd build/linux-4.14.186
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- LLVM=1 modules_prepare
```

原始输出（`build/logs/18-LLVM1-attempt.log`，`rc=2`）：

```
make: aarch64-linux-gnu-gcc: No such file or directory      （×3）
Cannot use CONFIG_CC_STACKPROTECTOR_STRONG: -fstack-protector-strong not supported by compiler
make: *** [Makefile:1135: prepare-compiler-check] Error 1
```

原因两条，都在源码里可查：
1. **4.14 的 Makefile 里没有 `LLVM` 这个变量**（`grep -c LLVM Makefile` 只有 2 处，都是 help 文本里的
   “LLVM assembly file”，没有任何 `LLVM=` 开关；`LLVM=1` 只是一条没人读的赋值），编译器仍取 `CC = $(CROSS_COMPILE)gcc`；
2. 顶层 **`Makefile:375`** 的 `CC = $(CROSS_COMPILE)gcc` 是**无条件赋值**，会覆盖环境变量 `CC`，
   所以 `export CC=clang` 这种写法也无效——**CC 必须作为 make 命令行参数**。

### 4.2 实际可用组合（已验证）

封装在 `build/buildenv.sh`（`kmake` 函数把下面这些当命令行变量注入）：

```bash
ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
CC="clang --target=aarch64-linux-gnu" LD=ld.lld AR=llvm-ar NM=llvm-nm \
OBJCOPY=llvm-objcopy OBJDUMP=llvm-objdump STRIP=llvm-strip READELF=llvm-readelf \
HOSTCC=gcc HOSTCXX=g++ HOSTLD=ld \
cc-name=gcc SKIP_VDSO_ASSEMBLY=1 SKIP_HOST_EXTRACT_CERT=1
```

形如：

```bash
/g/y7s-build-env/msys64/usr/bin/bash.exe -lc \
 'cd /g/Brands/vivo/Y系列/y7s-adapt/build && source buildenv.sh && kmake -C linux-4.14.186 modules_prepare'
```

`rc=0`，原始输出：`build/logs/08-modules_prepare.log`。

### 4.3 为跑通这条路必须打掉的 4 个坑（补丁都在 `build/patches/`）

| # | 现象（原始报错） | 根因 | 处置 | 补丁 |
|---|---|---|---|---|
| 1 | `prepare-compiler-check` 失败：`Cannot use CONFIG_CC_STACKPROTECTOR_STRONG…`；`arch/arm64/Makefile:48: Detected assembler with broken .inst`（`build/logs/02b-modules_prepare.log`） | 顶层 `Makefile:481` 的 `ifeq ($(cc-name),clang)` 分支在 `CROSS_COMPILE` 非空时强加 `--target=… --prefix= --gcc-toolchain=/ **-no-integrated-as** -Werror=unknown-warning-option`；本机没有 `aarch64-linux-gnu-as`，`-no-integrated-as` 直接报废 | `cc-name=gcc` 强制跳过该分支，让 clang 用自带集成汇编器（等价于新版内核 `LLVM=1` 的行为） | 无（命令行变量） |
| 2 | `fixdep: error opening config file: \r` → 之后 `… : No such file or directory`（`build/logs/03-…/04-…`） | Windows 版 clang 的 `-Wp,-MD` 依赖文件是 **CRLF**，`fixdep` 把 `\r` 当文件名；文件末尾的 `\r\n` 还会产出一个空 token | 改 `scripts/basic/fixdep.c`：解析依赖文件时把 `\r` 当空白，且 `p==m` 时收尾 | `patches/0001-fixdep-tolerate-CRLF-depfiles.patch` |
| 3 | `arch/arm64/kernel/vdso/gettimeofday.S:223: error: too many positional arguments`（`build/logs/05-modules_prepare.log`） | 4.14 的 vdso 汇编大量使用 GNU as 的 **keyword 宏参数**（`seqcnt_check fail=xxx`、`get_nsec_per_sec res=x9`、`clock_gettime_return, shift=1`），LLVM 集成汇编器不支持；本机无 GNU as | `arch/arm64/Makefile` 的 `prepare:` 加开关：`$(if $(SKIP_VDSO_ASSEMBLY),,vdso_prepare)`；vdso 与外部模块无关 | `patches/0002-arm64-Makefile-skip-vdso.patch` |
| 4 | `scripts/extract-cert.c:21: fatal error: openssl/bio.h` → 装上 `openssl-devel` 后变成 `undefined reference to ENGINE_by_id/ENGINE_init/…`（`build/logs/06-…/07-…`） | MSYS2 的 OpenSSL **4.1.0 已删除 ENGINE API**；`extract-cert` 只在 `CONFIG_SYSTEM_TRUSTED_KEYS` 非空时才会被执行，目标是空串 | `scripts/Makefile`：`hostprogs-$(CONFIG_SYSTEM_TRUSTED_KEYRING) += $(if $(SKIP_HOST_EXTRACT_CERT),,extract-cert)` | `patches/0003-scripts-Makefile-skip-extract-cert.patch` |

> 三个补丁都**默认不改变行为**：不设那两个 `SKIP_*` 变量、或把 `fixdep` 放回 Linux 上编译，行为与上游一致。
> 只有 `fixdep` 是对宿主工具源码的兼容性修补（CRLF 只会出现在 Windows 宿主上）。

### 4.4 产物

| 产物 | 状态 |
|---|---|
| `include/generated/autoconf.h` | ✅ 37,700 B，sha256 `2d901e0c…` |
| `include/generated/{bounds,asm-offsets,timeconst,utsrelease,autoksyms}.h` | ✅ |
| `include/config/auto.conf` + `include/config/*` | ✅ |
| `include/config/kernel.release` | `4.14.186`（不带 `LOCALVERSION` 时）/ `4.14.186-g42c8c426e-dirty`（带 `LOCALVERSION=` 时） |
| `scripts/basic/fixdep.exe` / `scripts/mod/modpost.exe` / `scripts/genksyms/genksyms.exe` | ✅（MSYS 宿主可执行） |

---

## 5. 步骤 4：冒烟测试

### 5.1 源码（都在 `build/smoketest/`）

- `hello.c` / `Makefile`（`obj-m := hello.o`）——最小模块
- `undef/undef.c` / `Makefile` —— 故意引用内核里不存在的 `y7s_missing_symbol_probe()`，测未定义符号行为

### 5.2 编译

```bash
cd /g/Brands/vivo/Y系列/y7s-adapt/build && source buildenv.sh
kmake -C linux-4.14.186 LOCALVERSION=-g42c8c426e-dirty M="$PWD/smoketest" modules
```

- 首次（不带 `LOCALVERSION`）：`build/logs/09-hello-build.log`，`rc=0`
- 对齐目标 vermagic 后：`build/logs/15-hello-localversion.log`，`rc=0`
- 实际编译命令（`smoketest/.hello.o.cmd` 里记账的那一条，节选）：

```
clang --target=aarch64-linux-gnu -Wp,-MD,…/.hello.o.d -nostdinc
  -isystem G:/ndk/android-ndk-r27c/toolchains/llvm/prebuilt/windows-x86_64/lib/clang/18/include
  -I./arch/arm64/include -I./arch/arm64/include/generated -I./include … -include ./include/linux/kconfig.h
  -D__KERNEL__ -mlittle-endian -Wall … -std=gnu89 -fno-PIE -mgeneral-regs-only -DCONFIG_AS_LSE=1
  -O2 -DCC_HAVE_ASM_GOTO -Wframe-larger-than=2800 -fstack-protector-strong …
  -DMODULE -mcmodel=large -DKBUILD_BASENAME='"hello"' -DKBUILD_MODNAME='"hello"'
  -c -o …/.tmp_hello.o …/hello.c
```

### 5.3 产物与属性（`build/logs/17-final-hello-inspect.log`）

| 项 | 值 |
|---|---|
| 文件 | `build/smoketest/hello.ko`（29,752 B，sha256 `9a9ab12d…5deaf`） |
| 同内容备份 | `build/smoketest/hello-target-vermagic.ko` |
| 未对齐版（对照） | `build/smoketest/hello-plain-4.14.186.ko`（29,600 B，sha256 `6c44fa1f…`） |
| ELF | `ELF64 / little endian / REL / Machine: AArch64` |
| `.modinfo` | 存在，0xD7 字节：`license=GPL`、`author=`、`description=`、`vermagic=…`、`name=hello`、`depends=`、`srcversion=` |
| `.gnu.linkonce.this_module` | 存在（0x380） |
| **vermagic** | **`4.14.186-g42c8c426e-dirty SMP preempt mod_unload modversions aarch64`** |
| 未定义符号 | `U printk`（正常导入，装载时由内核解析） |

**vermagic 与目标核对**（`build/logs/16-target-vermagic-from-elf.log`，取自 `kernel/vmlinux_y7s_A11.elf`）：

```
4.14.186-g42c8c426e-dirty SMP preempt mod_unload modversions aarch64     ← 目标核
vermagic=4.14.186-g42c8c426e-dirty SMP preempt mod_unload modversions aarch64  ← 我们编的 hello.ko
```

逐字节相同。做法：`LOCALVERSION=-g42c8c426e-dirty`（目标核的 `-g42c8c426e-dirty` 来自 setlocalversion，
我们的树不是 git 仓库，必须显式给），`SMP/preempt/mod_unload/modversions` 由 config 决定（目标 config 里都开着）。
不带该变量时得到 `4.14.186 SMP preempt mod_unload modversions aarch64` —— **装载会被 vermagic 校验拒**，所以这一步是必需的。

### 5.4 未定义符号行为（对 koreloc 路线是关键前置）——实测三组对照

| 场景 | 命令 | 结果 |
|---|---|---|
| A. 树里**没有** `Module.symvers` | `kmake -C linux-4.14.186 M=…/undef modules` | `WARNING: Symbol version dump ./Module.symvers is missing; modules will have no dependencies and modversions.`，`rc=0`，modpost **完全跳过**未定义符号检查（`have_vmlinux=0`），`undef.ko` 照出（28,680 B） |
| B. 有最小 `Module.symvers`（2 条：`printk`、`module_layout`），**不设** `KBUILD_MODPOST_WARN` | 同上 | `WARNING: "y7s_missing_symbol_probe" […/undef.ko] undefined!`，**rc=0，`.ko` 照出**（`build/logs/11-undef-nowarn.log`） |
| C. 同上 + `KBUILD_MODPOST_WARN=1` | `… KBUILD_MODPOST_WARN=1 modules` | 同一句 WARNING，`rc=0`，`.ko` 产出，`llvm-nm -u` → `U y7s_missing_symbol_probe`（`build/logs/12-undef-warn.log`、`13-undef-inspect.log`） |
| D. 对照：手工跑 modpost **不带 `-w`** | `scripts/mod/modpost.exe -m -i Module.symvers -o /dev/null -e /dev/null undef.o` | `ERROR: "y7s_missing_symbol_probe" [undef.ko] undefined!`，**rc=1** |

**结论（源码依据 + 实测）**：4.14 的 `scripts/Makefile.modpost:82` 是
`$(if $(KBUILD_EXTMOD)$(KBUILD_MODPOST_WARN),-w)` —— 只要走 **out-of-tree**（`KBUILD_EXTMOD` 非空），
`-w` 就一定会带上，`modpost` 里 `warn_unresolved=1`（`scripts/mod/modpost.c:2484`），
于是未定义符号**永远只是 WARNING，不会阻断 `.ko` 产出**；`KBUILD_MODPOST_WARN=1` 对 out-of-tree 是冗余的
（它真正的作用对象是 in-tree 构建，那里不设它才会走 `merror()` 硬失败）。

→ **koreloc「先把所有 `SHN_UNDEF` 改成 `SHN_ABS` 再装载」的路线，编译侧没有任何阻碍**：
`.ko` 可以先带着一堆 `U` 符号编出来，再离线固化；`undefined-left=0` 只作为装载前的自检指标。

最终形态（`build/logs/23-undef-final.log`）：`build/smoketest/undef/undef.ko` 28,768 B，
sha256 `65435a3dd5edbaaca24b55ca266acb3bc922b42b24fea1e7bf3d50e6d78b7253`，
vermagic 已随树对齐成 `4.14.186-g42c8c426e-dirty SMP preempt mod_unload modversions aarch64`，
未定义符号仅 `y7s_missing_symbol_probe` 一个。

---

## 6. 与目标内核 config 的差异（汇总）

```
目标 kernel/config_y7s.txt : 5362 行 / 4318 符号
本树 .config (olddefconfig): 4243 行 / 3319 符号
丢弃 1015（其中 456 项目标是启用的）  新增 16  改值 9
```

明细：`build/config-diff-dropped.txt`、`build/config-diff-dropped-enabled.txt`、
`build/config-diff-added.txt`、`build/config-diff-changed.txt`。

模块侧关键项（与目标一致，是好消息）：

| 符号 | 值 | 对装载的意义 |
|---|---|---|
| `CONFIG_MODULES` | y | — |
| `CONFIG_MODVERSIONS` | **y** | 装载时校验 `__versions` 里的 CRC；koreloc 固化后绕开 |
| `CONFIG_MODULE_SIG` | **not set** | **没有签名门**（不需要清 `sig_enforce`） |
| `CONFIG_MODULE_UNLOAD` | y | vermagic 里有 `mod_unload` |
| `CONFIG_SMP=y` / `CONFIG_PREEMPT=y` | y | vermagic 里 `SMP preempt` |
| `CONFIG_KPROBES` | **not set**（`CONFIG_HAVE_KPROBES=y`） | 上游 KSU 的 hook 底座缺失，见 §7-B |
| `CONFIG_STRICT_KERNEL_RWX` / `CONFIG_STRICT_MODULE_RWX` | y | 改 `sys_call_table` 要绕 RO |
| `CONFIG_ARM64_PAN` / `CONFIG_UNMAP_KERNEL_AT_EL0` | y | 影响 GhostLock 前提，不影响 KSU 本体 |

---

## 7. 要编 `kernelsu.ko` 还差什么（按致命度排序，逐条给落点）

### A. 已经具备（本次交付解决的）

1. **可用的 4.14 arm64 源码树 + `modules_prepare` 完成**：`build/linux-4.14.186`（`include/generated/autoconf.h` 已生成）。
2. **能编出 `.ko`**：NDK clang 18.0.3 + LLVM binutils，`-mcmodel=large`、`-mgeneral-regs-only` 等 4.14 需要的旗标全部被接受。
3. **vermagic 可精确对齐目标核**（`LOCALVERSION=-g42c8c426e-dirty`），已产出逐字节一致的 `hello.ko`。
4. **未定义符号不阻断编译**（§5.4），koreloc 固化路线在编译侧无障碍。
5. **没有签名门**（`CONFIG_MODULE_SIG` 未设），省掉 PD2157 那条 `sig_enforce` 清除步骤。

### B. 硬缺口（必须先解决，否则 `kernelsu.ko` 编出来也没意义）

1. **`CONFIG_KPROBES` 没开** → 上游 KernelSU 的 `kernel/Kconfig` 是 `depends on KPROBES && EXT4_FS`，
   在这份 config 下**根本编不出来**。只有两条路：
   - (a) 重编内核打开 `KPROBES`（= 刷 `boot.img`，属于 SAFETY R2 红线范围之外，本任务不做）；
   - (b) 移植 **no-kprobe 变体**：直接 patch `sys_call_table` + `security_hook_heads`
     （PD2157 的 `ksu_pd2157.ko` 字符串实证了这条形态：`legacy … direct syscall table mode`）。
     → 需要在这个树上把 KSU 的 kprobe hook 层替换成 syscall/LSM 层，工作量在这棵树之外。
2. **`Module.symvers` 没有真 CRC**。本次为了让 modpost 做未定义符号检查，只放了两条 `0x00000000` 的假条目。
   两条出路：
   - koreloc 路线：不需要 CRC（`SHN_ABS` 固化后 loader 不再解析），但**需要真的符号偏移表**：
     `kernel/vmlinux_y7s_A11.sym`（57,519 符号）+ `_text = 0xffffff8008080000` → 生成 `syms.txt`；
   - 常规 loader 路线：必须从目标 vmlinux 生成**带真实 CRC** 的 `Module.symvers`（genksyms 对每个 `EXPORT_SYMBOL` 算 CRC），
     否则 `disagrees about version of symbol` → 装载失败。
3. **ABI/结构偏移不等于目标核**（§3.1）：1,015 个 vendor 符号被 olddefconfig 丢掉，其中 456 项在目标核里是启用的。
   `task_struct`/`cred`/`seccomp`/`mm_struct`/`file` 等布局**必须自校验**，不能用本树的结果直接当真值。
   建议的落地方式（不需要设备）：在本树里编一个只做 `offsetof()`/`sizeof()` 的探针模块，
   把常量塞进一个只读数据段，然后本地 `llvm-objdump -s` 读出来，与 IDA 侧从 `vmlinux_y7s_A11.elf` 反编译得到的偏移逐项对比。

### C. 装载侧（顺序性依赖，不在本任务范围）

4. **目前 y7s 还没有 root/内核写原语**（见 `notes/KSU-4.14-GAP-ANALYSIS.md` §③）。
   `insmod` 需要 `CAP_SYS_MODULE`；KSU 模块必须由提权后的 daemon 调 `init_module` 装入
   （PD2157 的形态：`rootd_cli "M ksu_run.ko"`，判据 `/proc/modules` 出现 `kernelsu`）。
   → 顺序仍是：GhostLock 全链 → cred → daemon → 才能谈 KSU。
5. **`CONFIG_STRICT_KERNEL_RWX=y`**：`sys_call_table` 在 `.rodata`，patch 前要先解 RO
   （KSU 自带 `set_memory` 类处理；自写变体要自己实现，4.14 arm64 上可用 `set_memory_rw`/页表改写）。
6. **uapi 对齐**：驱动 / `ksud` / 管理器三者版本绑定（`notes/REF-KSU-PD2157.md` §5），错一个就"假成功"。

### D. 本机工具链的边界（要知道什么能做、什么不能做）

7. **没有 aarch64 GNU binutils/GNU as** → 这棵树**只能编模块，不能编整内核**：
   - 4.14 的 vdso 汇编（`arch/arm64/kernel/vdso/*.S`）用了 GNU as 的 keyword 宏参数，LLVM 集成汇编器不支持；
     本次用 `SKIP_VDSO_ASSEMBLY=1` 绕过（vdso 与模块无关）；
   - 若要真的编 `vmlinux`/`Image`，需要补一套 aarch64 GNU binutils（或改用 LLD + 修 vdso 汇编），
     并且还要处理 `-no-integrated-as` 之外的大量 asm 兼容问题。
8. **宿主 OpenSSL 4.x 删了 ENGINE API** → `scripts/extract-cert` 编不出来；本次用 `SKIP_HOST_EXTRACT_CERT=1` 跳过
   （只有 `CONFIG_SYSTEM_TRUSTED_KEYS` 非空才会执行它，目标是空串）。以后若要做模块签名，需要另配 OpenSSL 1.1。

---

## 8. 复现（一条命令）

```bash
/g/y7s-build-env/msys64/usr/bin/bash.exe -lc '/g/Brands/vivo/Y系列/y7s-adapt/build/rebuild.sh'
```

`build/rebuild.sh` 做的事：`config_y7s.txt → .config` → `olddefconfig` → `modules_prepare` →
写最小 `Module.symvers` → 以 `LOCALVERSION=-g42c8c426e-dirty` 编 `smoketest/hello.ko` → 打印 vermagic。
本次实跑记录：`build/logs/22-rebuild-all.log`（`rebuild_rc=0`，输出 vermagic 与目标一致）。

**这里踩到一个必须记住的点**：`include/config/kernel.release` 是在 **`modules_prepare` 阶段**生成的，
所以 `LOCALVERSION=` 必须同时给 `modules_prepare`（第一版 `rebuild.sh` 只给模块构建，结果编出来的
vermagic 又退回 `4.14.186`、装载必被拒）。现在的 `rebuild.sh` 两个阶段都给。
修好后重跑，产出与 §5.3 记录的 `hello.ko` **逐字节相同**：

```
9a9ab12d4db52580a8da57b850ad5ed4c572cfbdd6e04e9c5ce07922fbe5deaf  smoketest/hello.ko
```

也就是说：**一条命令可从零重建出与目标核 vermagic 完全一致、可复现的模块**。

---

## 9. 附录

### 9.1 交付物清单

| 路径 | 说明 |
|---|---|
| `build/linux-4.14.186.tar.xz` | 源包，101,287,080 B，sha256 `445b4261…a260`（= 官方） |
| `build/sha256-download.txt` / `build/sha256-official.txt` | 校验证据 |
| `build/linux-4.14.186/` | **4.14.186 源码树（已 olddefconfig + modules_prepare）**，903 MB |
| `build/config-olddefconfig.txt` | 生效的 `.config` 副本 |
| `build/config-diff-{dropped,dropped-enabled,added,changed}.txt` | config 差异明细 |
| `build/buildenv.sh` | 环境定义（`KVAR` + `kmake`），所有 make 都经它 |
| `build/rebuild.sh` | 一键重建 |
| `build/patches/0001..0003` + `*.orig` | 三个宿主侧补丁与原始文件 |
| `build/smoketest/{hello.c,Makefile}` | 冒烟模块 |
| `build/smoketest/{hello.ko,hello-target-vermagic.ko,hello-plain-4.14.186.ko}` | 产物（vermagic 已对齐/对照） |
| `build/smoketest/undef/{undef.c,Makefile,undef.ko}` | 未定义符号探针与产物（sha256 `65435a3d…`） |
| `build/artifacts.sha256` | 所有 `.ko` 与 `autoconf.h` 的 sha256 汇总 |
| `build/logs/01..23-*.log` | 每一步的原始输出（本报告所有数字的来源） |

### 9.2 日志索引（关键几条）

| 日志 | 内容 |
|---|---|
| `01-olddefconfig.log` | olddefconfig 全量输出 |
| `02b/03/04/05/06/07-modules_prepare.log` | 四个坑的失败现场（保留失败链，便于复查） |
| `08-modules_prepare.log` | **成功的一次**（`rc=0`） |
| `09/15-hello-*.log` | hello 编译（默认 / 对齐 vermagic） |
| `11/12/13-undef-*.log` | 未定义符号三组对照 |
| `16-target-vermagic-from-elf.log` | 从目标 vmlinux 取 vermagic |
| `17-final-hello-inspect.log` | `.ko` 终检（ELF 头/.modinfo/vermagic/未定义符号/sha256） |
| `18-LLVM1-attempt.log` | `LLVM=1` 不可用的原始报错 |
| `19/21-*` | 解包条目、符号链接清单 |
| `20-env-versions.log` | 工具链版本与产物 sha256 |
| `22-rebuild-all.log` | 一键重建实跑（含最终 vermagic 与 rc） |
| `23-undef-final.log` | 树对齐 vermagic 后 undef 模块的最终形态 |

### 9.3 没有做的事（刻意）

- **没有 git commit**（按要求由你统一提交）。
- 注意：仓库 `.gitignore` 第 17 行已经有 `build/`，所以报告和这些产物默认**不会被 `git add .` 收进去**。
  要留证据请显式强制加：
  ```bash
  git add -f build/BUILD-ENV-REPORT.md build/buildenv.sh build/rebuild.sh \
             build/patches build/smoketest build/config-diff-*.txt build/config-olddefconfig.txt \
             build/sha256-*.txt
  # build/logs/ 与 903MB 的 build/linux-4.14.186/ 建议不入库
  ```
- 没有升级/降级任何系统组件（MSYS2 装在仓外 `G:/y7s-build-env`，随删随弃）。
- 没有接触设备，因此没有触碰 `/data/local/tmp`、没有 `adb reboot`、没有 pstore 取证。
