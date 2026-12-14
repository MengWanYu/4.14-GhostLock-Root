# 02 静态侦察

> **阶段 2 / 9** ｜ 上一篇 [01 环境与工具链](./01-environment.md) ｜ 下一篇 [03 引导链](./03-bootstrap.md)
> **本章产出**：一张填好的偏移量表 + 目标内核的 `vmlinux`。
> **预计**：半天（同款机型可跳过，用 [参考偏移量](../reference/offsets.md)）

## 为什么先做这个

后面的每一步都建立在**结构偏移**上。偏移错一个字节，表现不是报错，是静默崩溃。
静态阶段做扎实，上机阶段才是一次过。

铁律：**任何上机动作之前，本章 12 项全部完成，并且用两条独立路径各推一遍。**

## 1. 拿到 vmlinux

```bash
# 从设备的 boot 分区取镜像
scripts/y7adb.sh shell 'dd if=/dev/block/by-name/boot of=/sdcard/boot.img'
scripts/y7adb.sh pull /sdcard/boot.img ./boot.img

# 解包（MTK 有自己的 header，magiskboot 未必认，先确认 magic）
magiskboot unpack boot.img
```

内核 ELF 通常是压缩的（gzip/lz4）。解压后丢进 IDA，按 `0xFFFFFF8008080000` 起载。

如果内核没有符号表，用 `vmlinux-to-elf` 从 kallsyms 重建，产出可直接加载的 ELF。

## 2. 十二项侦察

每项都是「反编译哪个函数 → 推出哪个值」。完整方法见
[偏移量与几何](../reference/offsets.md)，这里只列清单，方便打勾。

| # | 项 | 来源函数 | 用来干什么 |
|---|---|---|---|
| 1 | KASLR 静态基址 | vmlinux 程序头 `p_vaddr` | 算 slide 的基准 |
| 2 | `rq->curr` 偏移 | `__schedule` | 从运行队列反查当前 task |
| 3 | `task->files` 偏移 | `exit_files` | task → files |
| 4 | `files->fdt` / `fdarr` | `__alloc_fd`、`do_dup2` | files → 文件描述符表 |
| 5 | `struct file` 布局 | `do_dentry_open`、`__fput` | 伪造 fops |
| 6 | `task->cred` / `real_cred` | `commit_creds`、`prepare_creds` | 提权写点 |
| 7 | pidhash 表地址与常数 | `find_task_by_pid`、`alloc_pid` | pid → task |
| 8 | SELinux state 地址与位 | `selinux_enforcing` 符号 | 关 SELinux |
| 9 | RW 别名通道 | OEM 私有或通用替代 | 写只读页 |
| 10 | futex 几何 | `futex_init` | 扫描器参数 |
| 11 | kptr / kallsyms 可读性 | 运行时探针 | 能否拿符号 |
| 12 | OEM 守护画像 | `ps`、`capsh` | 决定 daemon 形态 |

## 3. 栈窗几何（最容易翻车的一段）

原语依赖栈上残留结构体的落点。落点算错，写入就落在别的栈帧里。

重推步骤：

1. 选定 stamp 载体 syscall。条件：拷贝源区可全控、走 `copy_from_user`、目标在执行栈。
2. 逐帧列完整调用链，每帧减法逐项记账。**漏一个 STP 就偏 0x60。**
3. 与 futex 残留几何比对，确认窗口与 waiter 域互不越界。
4. 用 pstore 定位法验证：首轮故意 stamp 一段 `0xAA`，崩溃后按特征串反推真实落点。

细节见 [偏移量与几何 § 栈窗](../reference/offsets.md) 与
[原始长文 §4](../appendix/original-guide.md)。

## 4. 交付物

把结果填进一张表，后面每章都要用它：

```markdown
| 项 | 取值 | 验证路径 |
|---|---|---|
| 内核基址（slide=0） | 0xffffff8008080000 | vmlinux p_vaddr |
| task->cred | +0x640 | commit_creds 反编译 + 运行时读回 |
| task->real_cred | +0x800 | 同上 |
| ... | ... | ... |
```

**双路径复核**：每一项至少要有「反编译推出来的值」和「运行时读回来的值」两个来源，
两者一致才算定。

## 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| 解包出来不是标准 boot 格式 | MTK 私有 header | 用 MTK 专用解包，或直接按 header magic 手解 |
| `vmlinux` 没有符号 | 出厂内核剥符号 | `vmlinux-to-elf` 从 kallsyms 重建 |
| 偏移推出来和运行时不一致 | 结构体被 OEM 重排 | 以运行时为准，回源码注释记下差异 |

## 下一步

偏移量表定稿 → [03 引导链](./03-bootstrap.md)。手上有同款机型现成表 → 直接进 03。
