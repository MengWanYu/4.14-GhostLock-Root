# 07 KernelSU 集成

> **阶段 7 / 9** ｜ 上一篇 [06 真 root 通道](./06-root-shell.md) ｜ 下一篇 [08 SELinux](./08-selinux.md)
> **本章产出**：管理器显示「工作中 [越狱模式]」，KSU 功能可用。
> **预计**：1 小时

## 三件套

KSU 由三部分构成，**必须成套**，不能拆开替换：

| 件 | 部署位置 | 绑定对象 |
|---|---|---|
| 内核模块 `kernelsu.ko` | 由 `insmod` 装入内核 | 内置期望的管理器签名证书 |
| 管理器 APK | 普通应用安装 | 必须用同一 keystore 签名 |
| `ksud` | `/data/adb/ksud` | 与内核模块比对 supercall 协议版本 |

- 内核侧 `manager/apk_sign.c` 的 `is_manager_apk()` 会解析 APK 签名块比对证书。
  换签名 → 内核不认这个管理器。
- `ksud` 与内核模块通过 supercall 的 `version` 字段（`KERNEL_SU_VERSION`）比对。
  版本不一致 → 管理器显示「未安装」。
- 换 KernelSU 上游版本 → 三件一起重编。

> **APK 与 `ksud` 不用自己编。** 直接从
> [Releases](https://github.com/MengWanYu/4.14-GhostLock-Root/releases) 下载签名版即可，
> 本仓 `Kbuild` 里已经钉好了配套的签名常量与版本号。
> 只有内核模块 `.ko` 需要针对本机内核自己编。
> 细节见 [产物复用](../reference/artifacts.md)。

产物可从 [Releases](https://github.com/MengWanYu/4.14-GhostLock-Root/releases) 取。

## 步骤

### 1. 部署 ksud

```bash
scripts/y7adb.sh push ksud /data/local/tmp/ksud
```

然后经第 06 章的通道放到目标位置并给权限：

```bash
bash scripts/rb.sh build/bridge/install-ksud.sh
```

脚本内容：

```sh
cp /data/local/tmp/ksud /data/adb/ksud
chmod 755 /data/adb/ksud
ls -la /data/adb/ksud
```

### 2. 安装管理器

```bash
scripts/y7adb.sh install bin/manager/KernelSU-*-signed.apk
```

### 3. 让管理器认出 KSU

如果管理器首页显示「未安装」，通常是三件套里有一件不匹配。逐项排查：

```bash
# 内核模块在不在
Y7S_PREFIX=debug.y7sf python tools/y7s_rootd.py run \
  "cat /sys/module/kernelsu/parameters/dbg_rb"

# ksud 在不在
scripts/y7adb.sh shell 'ls -la /data/adb/ksud'
```

### 4. 触发一次

```bash
scripts/y7adb.sh shell 'am force-stop me.weishu.kernelsu'
sleep 3
scripts/y7adb.sh shell 'am start -n me.weishu.kernelsu/.ui.MainActivity'
sleep 12
```

### 5. 验证

```bash
scripts/y7adb.sh shell 'uiautomator dump /sdcard/ui.xml'
scripts/y7adb.sh shell 'grep -o "工作中[^<]*" /sdcard/ui.xml'
```

预期：`工作中 [越狱模式]`。

## 一个必踩的坑

**从 `adb shell` 直接执行 `/data/adb/ksud` 不会提权。**

它按 uid 2000 运行，`ksud post-fs-data` 会在写 `/data/adb/ksu/bin/...` 时报：

```
Failed to extract bin assets
Caused by: failed to unlink /data/adb/ksu/bin/bootctl: Permission denied (os error 13)
```

这不是 bug，是设计。`ksud` 的提权靠内核侧的 `escape_with_root_profile()`，
而它开头有一道闸：

```c
if (cred->euid.val == 0) {
    pr_warn("Already root, don't escape!");
    goto out_abort_creds;
}
```

含义有两条：

1. 已经半 root 的进程（`cred` 是 0）调用 `su` 会被**拒绝**，`real_cred` 不会修正。
2. 只有从**非 root 进程**（管理器应用）发起的调用才会真正提权，走
   `commit_creds()`——它同时写 `cred` 和 `real_cred`，是完整 root。

所以：root 操作一律走管理器路径（安装模块触发 `customize.sh`，或用管理器的 root shell）。

## `/data/adb` 的权限

默认是 `0700 root`，`adb shell` 连穿都穿不进去。需要 shell 侧访问时：

```bash
Y7S_PREFIX=debug.y7sf python tools/y7s_rootd.py run "chmod /data/adb 457"
```

`457` 是八进制 `0711` 的十进制写法——**daemon 的 `chmod` 按十进制解析 mode**，
直接传 `711` 会得到 `0o1307` 加 sticky 位。

## 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| 管理器显示「未安装」 | 三件套版本/签名不匹配 | 逐项核对，必要时三件一起换 |
| `ksud` 报 `EACCES` | 从 shell 直接执行 | 改走管理器路径 |
| 管理器闪退 | APK 与内核模块证书不匹配 | 用配套的签名版本 |
| 模块列表空白 | 管理器持有过期 shell 缓存 | 强制停止管理器后重开 |

## 下一步

越狱模式成立 → [08 SELinux](./08-selinux.md)。
