# 参考机型：vivo X70

> 参考手册 ｜ 原语链的**原始验证平台**。本仓的方法与几何常数大部分来自这台机器。

## 平台参数

| 项 | 值 |
|---|---|
| 型号 | vivo X70（PD2133 / V2133A） |
| SoC | MT6893（Dimensity 1200），arm64 |
| 内核 | 4.14.186 |
| 系统 | Android 11（OriginOS 1 / OS1） |
| 角色 | 原语链首次跑通平台，30+ 个 boot、50+ 次崩溃取证 |
| 几何常数 | [`src/target_x70.h`](../../src/target_x70.h)（309 行，204 个常数） |

这台机器的价值不在"能跑通"，在于**每一次崩溃都有 pstore 取证**，
所以本仓的栈窗几何、帧和修正、崩溃特征表都能追到具体某一次 boot。

## 常数分组

全部定义在 `src/target_x70.h`，按用途分七组：

| 组 | 关键值 | 用途 |
|---|---|---|
| KASLR 基址 | `KIMAGE_TEXT_BASE_STATIC = 0xFFFFFF8008080000` | 静态基准，配 slide 用 |
| futex 残留几何 | `q @ S0-0x258`、`rt_waiter @ S0-0x210`、`hb @ S0-0x1E8` | 原语第一步的落点 |
| stamp 载体 | `greqs @ S0-0x2A0`，拷贝 `264` 字节 | 伪造 waiter 的写入载体 |
| waiter 字段 | `GREQS_TO_RT_*`：base `0x90`、right `0x98`、left `0xA0`、pi_tree `0xA8`、task `0xC0`、lock `0xC8`、prio `0xD0` | 伪造结构体的字段偏移 |
| misc 桥 | `MISC_LIST_HEAD`、`MISC_MTX`、`DYNAMICMINORS`、`MISC_CLASS` | 两段布局的挂载点 |
| vivo fops 布局 | `open @ +0x60`、`release @ +0x68`、`read @ +0x10`、`write @ +0x18`、`ioctl @ +0x48` | OEM 重排过的 fops 表 |
| 符号 | `ASHMEM_FOPS`、`CONFIGFS_READ/WRITE_FILE`、`SIMPLE_READ/WRITE` | 桥接可用函数 |

## 与参考机型（Y7s）的差异

| 维度 | X70 | Y7s |
|---|---|---|
| SoC | MT6893 | MT6768 |
| 系统 | Android 11（OS1） | Android 11 |
| `task->cred` | 约 `+0x618`（原文标注「以实测为准」） | `+0x640` |
| `task->real_cred` | 未单列 | `+0x800` |
| RW 别名通道 | vivo 自带 fixmap 槽表（OEM 私货） | 走通用替代 |
| 常量完整度 | 204 个常数齐全 | 部分字段仍在补 |

**不能互相套用。** 结构体被两家 OEM 各自重排过，凡是偏移都必须按机型重测。

## 已知不一致

`src/target_x70.h` 头部注释写 `rt_waiter@S0-0x1E0`（2026-09-03 修正），
但 `X70_RT_WAITER_DEPTH` 定义为 `0x210`。两者差 `0x30`。

使用前请以**实测**为准：用 canary 故意 stamp 一段特征值，按 pstore 回滚区定位真实落点。
这条差异已在本页登记，未擅自改动源码常数。

## 复核这些常数需要什么

本页只记录，不复核。要复核得准备：

- X70 的 `boot.img` → `vmlinux`（本仓不含）
- 符号表或可用的 kallsyms 转储
- 一次能接受崩溃的开机预算

原语链设计（不是几何常数）的完整推导见
[原始长文](../appendix/original-guide.md)。

## 相关脚本

`scripts/` 下这几个脚本带 X70 强绑定常数，换机型前先看
[脚本清单](./scripts.md) 的「参考机型专用」一节：
`g4rpc.py`、`run58l_chainB.py`、`run58l_disktruth.py`、`run58l_rollback.py`。
