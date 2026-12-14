# 参考：偏移量与几何

> 参考手册 ｜ 用于 [02 静态侦察](../guide/02-recon.md) 填表。换机型必须重测。
> 本页数值来自参考机型（见 [参考机型](./device-y7s.md)），**不可直接套用到其他设备**。

## 一、必须先测的量

| 项 | 用途 | 测法 | 参考机型取值 |
|---|---|---|---|
| 内核基址（slide=0） | 一切地址的基准 | `vmlinux` 程序头 `p_vaddr` | `0xffffff8008080000` |
| 符号基准 | 烘绝对地址的锚点 | 取一个固定符号的静态地址 | `0xffffff8009eaa630` |
| `task->cred` | 提权写点 | 反编译 `commit_creds` | `task + 0x640` |
| `task->real_cred` | 完整 root 判据 | 同上（`commit_creds` 同时写两个） | `task + 0x800` |
| `struct module.init` | 模块装载 | 反编译模块初始化路径 | `0x160`（donor 树为 `0x150`） |
| `thread_info.flags` | 清 `TIF_SECCOMP` | 反编译 `syscall_trace_enter` | `task + 0x0` |
| `seccomp.mode` / `filter` | 同上 | 反编译 `__secure_computing` | `+0x890` / `+0x898` |
| `rq->curr` | 运行队列反查当前 task | 反编译 `__schedule` | 4.14 通用 `+0xB70`，percpu 布局需实测 |
| `task->files` | task → files | 反编译 `exit_files` | 见参考机型 |
| `files->fdt` / `fdarr` | files → 描述符表 | 反编译 `__alloc_fd`、`do_dup2` | `+0x20` / `+0x08` |
| `struct file` 布局 | 伪造 fops | `do_dentry_open` / `__fput` | dentry`+0x18` inode`+0x20` f_op`+0x28` |
| pidhash 表地址与常数 | pid → task | `find_task_by_pid`、`alloc_pid` | jhash 族，常数须从本内核抄 |
| SELinux state | 关闭 SELinux | `selinux_enforcing` 符号 | state qword bit8，页内 `+0x900` |
| futex 几何 | 扫描器参数 | `futex_init` | hashsize 2048 / mask `0x7FF` |

## 二、双路径复核

每一项都要两个独立来源，一致才算定：

```
静态：反编译推出 →
运行时：从设备读回   →
两者比对
```

运行时读回的常用手段：

```bash
# 结构体字段读回（用 daemon 的 cat 或自建探针模块）
# S 表达式：读 /proc/<pid>/status 的 Uid 行验证 real_cred
```

## 三、栈窗几何

原语依赖的栈上落点，是本仓最容易算错的地方。

### 重推步骤

1. **选载体 syscall**。条件：拷贝源 `0x10..0x108` 区可全控、走 `copy_from_user`、
   目标在执行栈。
2. **逐帧列调用链**。每帧减法逐项记账，漏一个 `STP` 就偏 `0x60`。
3. **与 futex 残留几何比对**。窗口与 waiter 域必须全内含且互不越界。
4. **pstore 定位法验证**。首轮故意 stamp 一段 `0xAA`，崩溃后按特征串反推真实落点。

### 参考机型的几何

```
载体落点   dst = S0 - 0x2A0     （S0 = syscall wrapper 入栈后 SP）
futex 残留 q       @ S0 - 0x258
           rt_waiter @ S0 - 0x210
           hb        @ S0 - 0x1E8
窗口边界    [S0-0x2A0, S0-0x198)
```

### 两个必踩的坑

| 坑 | 表现 | 防法 |
|---|---|---|
| 帧和少加一个 `STP` | 写入偏 `0x60`，落进相邻帧 | 逐帧记账，双路径复核 |
| in-frame 偏移忘回加 | 同样偏移，症状相同 | 每个字段都写清是 frame 相对还是 SP 相对 |

## 四、KASLR slide

```
slide_base = 内核基址 + slide
delta      = slide_base - 符号基准（slide=0 时的值）
```

`delta` 就是 `tools/und_abs.py --slide` 要的参数。

**slide 只在单次开机内有效。** 装载前用 `/proc/uptime` 核对设备没重启过。

## 五、换机型的顺序

```
1. 解包本机 boot，拿 vmlinux
2. 按上表逐项测，填新表
3. 用新旧表对比，找出「结构体被 OEM 重排」的项
4. 重排的项优先用运行时读回确认
5. 把结果写进本目录，别留在聊天记录里
```
