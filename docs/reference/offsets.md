# 参考：偏移量与几何

> 参考手册 ｜ 用于 [02 静态侦察](../guide/02-recon.md) 填表。**换机型必须重测，不可互相套用。**
>
> 两台参考机型的取值并列给出，方便对照。两家的结构体都被 OEM 重排过。

| 机型 | 平台 | 系统 | 常数文件 |
|---|---|---|---|
| Y7s（PD1913F） | MT6768 | Android 11 | [偏移表下文](#一结构偏移) |
| X70（PD2133） | MT6893 | Android 11（OS1） | [`src/target_x70.h`](../../src/target_x70.h) |

## 一、结构偏移

| 项 | 测法 | Y7s | X70 |
|---|---|---|---|
| 内核基址（slide=0） | `vmlinux` 程序头 `p_vaddr` | `0xffffff8008080000` | `0xffffff8008080000` |
| 符号基准 | 取一个固定符号的静态地址 | `0xffffff8009eaa630` | — |
| `task->cred` | 反编译 `commit_creds` | `task + 0x640` | 约 `+0x618`（原文标注以实测为准） |
| `task->real_cred` | 同上（`commit_creds` 同时写两个） | `task + 0x800` | 未单列 |
| `task->files` | 反编译 `exit_files` | 见 [X70 页](./device-x70.md) | `+0x818` |
| `files->fdt` | 反编译 `__alloc_fd` | `+0x20` | `+0x20` |
| `fdt->fd` | 同上 | `+0x08` | `+0x08` |
| `struct file` dentry | `do_dentry_open` / `__fput` | `+0x18` | `+0x18` |
| `struct file` f_inode | 同上 | `+0x20` | `+0x20` |
| `struct file` f_op | 同上 | `+0x28` | `+0x28` |
| `struct module.init` | 反编译模块初始化路径 | `0x160`（donor 树 `0x150`） | 待测 |
| `thread_info.flags` | `syscall_trace_enter` | `task + 0x0` | 待测 |
| `seccomp.mode` / `filter` | `__secure_computing` | `+0x890` / `+0x898` | 待测 |
| `rq->curr` | `__schedule` | `+0xB70`（percpu，需实测） | `+0xB70`（percpu，需实测） |
| SELinux state 页 | `selinux_enforcing` 符号 | 待补 | `+0x900`，bit8 为 enforce |
| pidhash golden | `find_task_by_pid` / `alloc_pid` | 待补 | `0x61C8864680B583EB` |

## 二、栈窗几何

`S0` = syscall wrapper 入栈后的 SP，深度向下增长。

| 项 | Y7s | X70 |
|---|---|---|
| stamp 载体落点 | 待补 | `S0-0x2A0`（greqs，264B 拷贝） |
| futex `q` | 待补 | `S0-0x258`（大小 `0x70`） |
| `rt_mutex_waiter` | 待补 | `S0-0x210`（大小 `0x48`） |
| `hb` 指针槽 | 待补 | `S0-0x1E8` |
| 窗口边界 | 待补 | `[S0-0x2A0, S0-0x198)` |

X70 的 `rt_waiter` 存在一处源码内不一致：头部注释写 `0x1E0`，`#define` 是 `0x210`，差 `0x30`。
以实测为准，详见 [X70 页](./device-x70.md#已知不一致)。

### 重推步骤（与机型无关）

1. **选载体 syscall**。条件：拷贝源 `0x10..0x108` 区可全控、走 `copy_from_user`、
   目标在执行栈。
2. **逐帧列调用链**。每帧减法逐项记账，漏一个 `STP` 就偏 `0x60`。
3. **与 futex 残留几何比对**。窗口与 waiter 域必须全内含且互不越界。
4. **pstore 定位法验证**。首轮故意 stamp 一段 `0xAA`，崩溃后按特征串反推真实落点。

### 两个必踩的坑

| 坑 | 表现 | 防法 |
|---|---|---|
| 帧和少加一个 `STP` | 写入偏 `0x60`，落进相邻帧 | 逐帧记账，双路径复核 |
| in-frame 偏移忘回加 | 同样的偏移，症状相同 | 每个字段写清是 frame 相对还是 SP 相对 |

## 三、X70 的原语链常数

`src/target_x70.h` 里按组定义，摘要见 [X70 页](./device-x70.md#常数分组)：

| 组 | 数量级 | 示例 |
|---|---|---|
| waiter 字段偏移 | 7 个 | `GREQS_TO_RT_BASE 0x90`、`..._TASK 0xC0` |
| misc 桥挂载点 | 4 个 | `MISC_LIST_HEAD`、`DYNAMICMINORS` |
| vivo fops 布局 | 7 个 | `VIVO_FOPS_OPEN 0x60`、`..._RELEASE 0x68` |
| 可用符号 | 5 个 | `ASHMEM_FOPS`、`CONFIGFS_READ_FILE` |

## 四、双路径复核

每一项都要两个独立来源，一致才算定：

```
静态：反编译推出 →
运行时：从设备读回 →
两者比对
```

运行时的最低要求：

```bash
# real_cred 是否正确（Uid 行读的是 real_cred，不是 cred）
cat /proc/<pid>/status | grep '^Uid:'
```

## 五、KASLR slide

```
slide_base = 内核基址 + slide
delta      = slide_base - 符号基准（slide=0 时的值）
```

`delta` 就是 `tools/und_abs.py --slide` 的参数。
**slide 只在单次开机内有效**，装载前用 `/proc/uptime` 核对设备没重启过。

## 六、换机型的顺序

```
1. 解包本机 boot，拿 vmlinux
2. 按第一张表逐项测，填新列
3. 与两台参考值对比，找出被 OEM 重排的项
4. 重排的项优先用运行时读回确认
5. 结果写进本文件，别留在聊天记录里
```
