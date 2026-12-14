# 参考：产物复用

> 参考手册 ｜ 结论：**管理器 APK 和 `ksud` 直接下载用，不需要自己编。**
> 自己编的只有内核模块 `.ko`。

## 谁需要编什么

| 件 | 需要自己编吗 | 原因 |
|---|---|---|
| 管理器 APK | **不需要** | 从 [Releases](https://github.com/MengWanYu/4.14-GhostLock-Root/releases) 下载签名版直接用 |
| `ksud` | **不需要** | 同上，aarch64 版本通用 |
| 内核模块 `kernelsu.ko` | 需要 | `vermagic` 与本机内核绑定，无法跨设备 |
| 原语链二进制 | 需要 | 结构偏移与本机内核绑定 |

省掉的正是最繁琐的一段：Rust 交叉编译、NDK 链接器配置、Gradle + JDK、keystore 签名。

## 为什么能直接用

这三件之间有两处绑定，但**绑的都是编译期常量，不是设备属性**：

| 绑定 | 常量 | 位置 |
|---|---|---|
| 内核模块 ↔ 管理器 APK | 签名证书 size / hash | `build/ksu-src/Kbuild` 的 `KSU_EXPECTED_SIZE` / `KSU_EXPECTED_HASH` |
| 内核模块 ↔ `ksud` | 协议版本号 | `build/ksu-src/Kbuild` 的 `KSU_VERSION` |

本仓的 `Kbuild` 里这三个默认值已经改成发布产物对应的值：

```make
KSU_VERSION        ?= 32525
KSU_EXPECTED_SIZE  ?= 0x033b
KSU_EXPECTED_HASH  ?= c1ceb9338fa240661e565603561d604652eabc6d06ee198eae382f3f66a14800
```

所以**从本仓源码编内核模块，不传任何额外参数就是对的**：

```bash
bash scripts/ksu_build.sh
```

构建输出里应当看到：

```
-- KernelSU version: 32525
-- KernelSU Manager signature size: 0x033b
-- KernelSU Manager signature hash: c1ceb9338fa240661e565603561d604652eabc6d06ee198eae382f3f66a14800
```

这三行对不上，管理器就会显示「未安装」，而且**没有任何其他提示**——这是最容易白费一轮的地方。

## 什么时候才需要重编用户态

| 情况 | 要做什么 |
|---|---|
| 用发布产物 | 什么都不用做 |
| 自己签 APK | 改 `KSU_EXPECTED_HASH` / `KSU_EXPECTED_SIZE` 匹配你的证书，重编内核模块；APK 也重签 |
| 改 KernelSU 上游版本 | 三件一起重编，`KSU_VERSION` 跟着上游走 |
| 改包名 | 改 `KSU_PACKAGE_NAME`，管理器 APK 也要改包名 |

上游默认的 hash 是 `c371061b19d8c7…`（不属于本仓）。如果谁从上游源码而不是本仓源码编模块，
必须显式传本仓的 hash，否则管理器识别不了。

## 两条边界

**架构**：`ksud` 是 aarch64。纯 32 位 arm 设备需要重新编 armv7 版本。

**API level**：产物按 `android28` 目标编译。Android 9 以下可能缺符号。
4.14 内核的设备基本都在 Android 9～11，实际影响很小。

## 许可

KernelSU 为 GPL-3.0。本仓源码在树上，分发产物时一并指向本仓即满足源码可得性要求。
