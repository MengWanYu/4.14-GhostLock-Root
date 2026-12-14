# 08 SELinux

> **阶段 8 / 9** ｜ 上一篇 [07 KernelSU 集成](./07-kernelsu.md) ｜ 下一篇 [09 端到端验收](./09-verification.md)
> **本章产出**：SELinux 关闭，或按需放行到能干活的程度。
> **预计**：10 分钟

## 先判断要不要关

| 场景 | 是否需要关 |
|---|---|
| 只是跑通 root、装模块 | 可以先不关，遇到 `avc: denied` 再针对性加规则 |
| 要让 zygisk / 框架模块真的生效 | 通常需要关，或完整导入模块自带的 `sepolicy.rule` |
| 只做研究、不长期使用 | 关掉最省事 |

## 关掉（免重启）

用第 03 章的 daemon 写一次，立即生效，不需要重启：

```bash
printf '0' > /tmp/zero
Y7S_PREFIX=debug.y7sf python tools/y7s_rootd.py push /tmp/zero /sys/fs/selinux/enforce
scripts/y7adb.sh shell 'getenforce'
```

预期：`Permissive`。

这一条的代价是设备整体失去 SELinux 保护，研究机上可以接受，日常机上不建议。

## 只放行不改模式

模块自带的 `sepolicy.rule` 由 KernelSU 在 `post-fs-data` 阶段导入。
让 `ksud` 以正确凭据跑一次即可：

```bash
bash scripts/rb.sh build/bridge/apply-sepolicy.sh
```

```sh
# apply-sepolicy.sh
/data/adb/ksud post-fs-data 2>&1 | tail -20
```

预期能看到逐条 `NormalPerm(...)` 输出，例如：

```
NormalPerm(NormalPerm { op: "allow", source: ["zygote"], target: ["zygote"],
                        class: ["process"], perm: ["execmem"] })
```

看到这些就说明规则进内核了。

## 权限相关的三个坑

**1. `/data/adb` 是 `0700 root`**

`adb shell` 无法穿越，`ls /data/adb` 会 `Permission denied`：

```bash
Y7S_PREFIX=debug.y7sf python tools/y7s_rootd.py run "chmod /data/adb 457"
```

**2. daemon 的 `chmod` 按十进制解析**

`chmod /data/adb 711` 得到的是 `0o1307` 加 sticky 位。八进制 `0o711` 要写成 `457`。

**3. `call_usermodehelper()` 的 `rc=256` 不是代码 bug**

内核模块里用 UMH 起子进程，子进程落在 kernel 的 SELinux 域，读写都被拒，
helper 返回退出码 1（编码成 `rc=256`）。看起来像代码写错，实际是策略限制。
要让 UMH 干活，得先在核心里 `commit_creds` 并解决域问题——通常不值得，
改走用户态 root 通道更省事。

## 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| 写入 `enforce` 返回 `rc=0` 但 `getenforce` 还是 `Enforcing` | 设备有二次强制 | 查 OEM 是否有额外开关；或在 `post-fs-data` 阶段写 |
| 关掉后设备不稳定 | 某些服务依赖相应域隔离 | 改回 `Enforcing`，按 `avc` 日志逐条放行 |
| 模块 `sepolicy.rule` 没生效 | `ksud` 没以正确凭据运行 | 走管理器路径重跑 `post-fs-data` |

## 下一步

SELinux 处理完 → [09 端到端验收](./09-verification.md)。
