# 01 环境与工具链

> **阶段 1 / 9** ｜ 上一篇 [00 全流程总览](./00-overview.md) ｜ 下一篇 [02 静态侦察](./02-recon.md)
> **本章产出**：一个能编译内核模块、能安全上机的环境。
> **预计**：1 小时

## 目标

三件事，缺一件后面都做不了：

1. 能编译 aarch64 用户态程序（原语二进制）
2. 能编译 4.14 内核模块（KSU）
3. adb 能连设备，且**只会**碰到你那台

## 1. 主机环境

| 组件 | 用途 | 说明 |
|---|---|---|
| MSYS2 / bash | 跑脚本 | Windows 上必须，Linux 原生即可 |
| Android NDK r27c | 编 aarch64 用户态 | **禁 `-static`**，Android 11 会以 TLS 对齐为由拒绝 |
| 4.14.186 内核源码树 | 编内核模块 | 版本必须与目标内核一致，否则 vermagic 不匹配 |
| JDK 21 + Gradle | 编管理器 APK | 只在需要重编管理器时用 |

构建环境的具体装法见 [`build/buildenv.sh`](../../build/buildenv.sh) 与
[`build/BUILD-ENV-REPORT.md`](../../build/BUILD-ENV-REPORT.md)。

## 2. 设备连接

不要把序列号写死在脚本里。写 `y7adb.sh` 会读的环境变量：

```bash
cp .env.example .env.local      # 若仓库未提供，手工创建
cat > .env.local <<'EOF'
Y7S_SERIAL=<你的设备序列号>
ADB=/path/to/adb
EOF
```

`.env.local` 已在 `.gitignore` 里，不会误提交。

验证：

```bash
scripts/y7adb.sh devices
scripts/y7adb.sh shell 'cat /proc/uptime; getenforce'
```

预期：`devices` 列出你那台；`uptime` 有数字；`getenforce` 返回 `Enforcing` 或 `Permissive`。

设备不在线时脚本会直接退出（`exit 9`），不会退化成"对别的设备执行"。这是刻意的。

## 3. 安全阀

上机前把这几条设好，否则一次崩溃就是七分钟甚至砖。

```bash
# 屏幕超时压到最短，防烧屏
scripts/y7adb.sh shell 'settings put system screen_off_timeout 7000'

# 每条命令都带超时，别让它挂住
timeout 60 scripts/y7adb.sh shell '<命令>'
```

设备访问串行化（多个终端 / agent 同时操作会互相打断）：

```bash
rmdir /tmp/y7s-device.lock.d 2>/dev/null
timeout 60 scripts/devlock.sh scripts/y7adb.sh shell '<命令>'
```

## 4. 编译验证

先确认编译器能产出目标架构的二进制：

```bash
$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/clang \
  --target=aarch64-linux-android24 -O2 -Wall \
  -o /tmp/hello src/t00l.c
file /tmp/hello
```

预期：`ELF 64-bit LSB ... ARM aarch64`。

内核模块：

```bash
bash scripts/mod_build.sh <模块名>
```

预期在 `build/mod-<模块名>/` 下得到 `.ko`，编译输出零 error。

如果报 `vermagic` 或符号未定义，说明内核源码树版本不对——回到本节第 1 点。

## 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| `-static` 产物在设备上被拒 | Android 11 TLS 对齐检查 | 去掉 `-static`，用平台 linker |
| `mod_build.sh` 找不到内核树 | `LOCALVERSION` 或路径不对 | 检查 `build/buildenv.sh` |
| adb 报 `more than one device` | 序列号没传进封装脚本 | 检查 `.env.local` |
| 命令无输出且卡住 | 没加 `timeout` | 所有上机命令统一加超时 |

## 下一步

环境就绪 → [02 静态侦察](./02-recon.md)。
同款机型、手上有现成偏移量 → 可跳 [03 引导链](./03-bootstrap.md)。
