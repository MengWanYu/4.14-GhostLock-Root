# 参考机型：vivo Y7s

本套件的参数在下列平台上实测。移植到其他机型时，本页所有数值都需要重新测量；
本页用于说明需要测哪些量、以及它们在该平台上的取值形态。

## 平台参数

| 项 | 值 |
|---|---|
| 型号 | vivo Y7s（PD1913F / V1913A） |
| SoC | MT6768（Helio P65），arm64 |
| 内核 | `4.14.186-g42c8c426e-dirty` |
| 系统 | Android 11（`RP1A.200720.012` / `PD1913F_EX_A_8.7.25`） |
| 内核配置 | 见 `kernel/config_y7s.txt` |

## 分区布局

独立分区，非 dynamic partition（非 super）。

| 分区 | 设备节点 | 容量 |
|---|---|---|
| `system` | `mmcblk0p39` | 5.9 GB |
| `vbmeta` | `mmcblk0p6` | 8 MB |
| `expdb` | `mmcblk0p4` | 20 MB |

## 需要重新测量的量

移植时下列数值不可沿用，必须在本机重新确定：

| 量 | 本机取值 | 测量方法 |
|---|---|---|
| `task->cred` 偏移 | `0x640` | 与 `task_struct` 布局比对，或用已知 cred 指针反推 |
| `task->real_cred` 偏移 | `0x800` | 同上 |
| `struct module.init` 偏移 | `0x160`（donor 树为 `0x150`） | 反汇编 `struct module` 初始化路径 |
| `thread_info.flags` / `seccomp` 布局 | `+0x0` / `+0x890` / `+0x898` | 反汇编 `syscall_trace_enter`、`__secure_computing` |
| 每开机 KASLR slide | 每次不同 | 内核指针泄漏，或静态基准加偏移 |

## 固件指纹

- [`../device/y7s-system-fingerprint.txt`](../../device/y7s-system-fingerprint.txt)
- [`../device/y7s-recovery-fingerprint.txt`](../../device/y7s-recovery-fingerprint.txt)

## 已知限制

- 内核模块不可卸载，因此每次开机只能验证一个内核侧假设。
- 硬件看门狗复位不写 pstore，崩溃取证只能拿到上一次开机的记录。
- 强制重启 `zygote` 会导致设备停在 PreLoader，需要物理断电。
