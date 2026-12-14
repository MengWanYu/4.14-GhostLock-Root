# 06 真 root 通道

> **阶段 6 / 9** ｜ 上一篇 [05 模块装载](./05-module-load.md) ｜ 下一篇 [07 KernelSU 集成](./07-kernelsu.md)
> **本章产出**：一条不依赖引导链的 root 命令通道，凭据是 `Uid: 0 0 0 0`。
> **预计**：30 分钟

## 这一章解决什么

第 03 章拿到的 daemon 是**半个 root**：`task->cred` 是 0，但 `task->real_cred` 还是原值。
后果是所有走 `PTRACE_MODE_*_REALCREDS` 的检查都会失败——`ptrace`、`process_vm_writev`、
`/proc/<pid>/status` 的 `Uid` 行全部不认。

本章用 KernelSU 自己的提权路径换一个**完整** root 上下文，
代价是需要一次模块安装，收益是这条路完全不需要内存原语。

## 原理

两件事：

1. KernelSU 会往 init 注入一段 rc，在开机过程中**四次**执行 `/data/adb/ksud`
   （`post-fs-data` / `nonencrypted` / `trigger_restart_framework` / `boot_completed`）。
2. KSU 模块的 `customize.sh` 在管理器安装模块时以**完整 root 凭据**运行。

所以用 `customize.sh` 起一个命令服务器，就得到了一个稳定的 root 通道。

## 步骤

### 1. 造一个执行器模块

`module.prop`：

```
id=y7s_exec2
name=y7s exec bridge
version=v2
versionCode=2
author=<you>
description=real-root command bridge
```

`customize.sh`：

```sh
#!/system/bin/sh
LOG=/data/local/tmp/y7s-cmd.log
{
  echo "=== executor $(date) uptime=$(cat /proc/uptime)"
  id
  grep -E "^Uid:" /proc/self/status
} >> $LOG 2>&1
chmod 666 $LOG 2>/dev/null

# 清掉可能卡住的旧轮询器
for d in /proc/[0-9]*; do
  c=$(tr "\0" " " < $d/cmdline 2>/dev/null)
  case "$c" in
    *y7s-bridge-loop*|*y7s-req.run*) kill -9 ${d#/proc/} 2>/dev/null ;;
  esac
done

setsid nohup sh /data/local/tmp/y7s-bridge-loop.sh </dev/null >/dev/null 2>&1 &
```

**两个硬要求：**

- **不能 `exit`。** 调用 `exit` 会短接安装器，你得到的是假的「刷写失败」。
- 轮询器要在后台起，`setsid nohup ... &`。

### 2. 轮询器本体

放在 `/data/local/tmp/y7s-bridge-loop.sh`（这个路径 shell 可写，改起来不用 root）：

```sh
#!/system/bin/sh
LOG=/data/local/tmp/y7s-cmd.log
while true; do
  if [ -s /data/local/tmp/y7s-req.sh ]; then
    mv /data/local/tmp/y7s-req.sh /data/local/tmp/y7s-req.run 2>/dev/null
    if [ -s /data/local/tmp/y7s-req.run ]; then
      (
        echo "### start $(date) up=$(cut -d' ' -f1 /proc/uptime)" >> $LOG
        sh /data/local/tmp/y7s-req.run >> $LOG 2>&1
        echo "### rc=$? end" >> $LOG
        rm -f /data/local/tmp/y7s-req.run
        chmod 666 $LOG 2>/dev/null
      ) &
    fi
  fi
  sleep 2
done
```

**请求必须放后台子 shell。** 一条挂住的命令会把单线程轮询器永久占死，
而你在 shell 侧杀不掉它，只能重启设备。

### 3. 装进管理器

```bash
# 把 zip 放进管理器的缓存目录（需要 root 权限，用 daemon push）
Y7S_PREFIX=debug.y7sf python tools/y7s_rootd.py push \
  executor.zip /data/data/me.weishu.kernelsu/cache/executor.zip

# 唤起安装界面
scripts/y7adb.sh shell 'am start -a android.intent.action.VIEW \
  -d "content://me.weishu.kernelsu.fileprovider/cache/executor.zip" \
  -t application/zip me.weishu.kernelsu'

# 8 秒后点确认按钮
scripts/y7adb.sh shell 'input tap <x> <y>'
```

确认按钮位置用 `uiautomator dump` 动态找，别硬编码：

```bash
scripts/y7adb.sh shell 'uiautomator dump /sdcard/ui.xml'
scripts/y7adb.sh shell 'grep -o "text=\"确定\"[^>]*bounds=\"[^\"]*\"" /sdcard/ui.xml'
```

### 4. 验证

```bash
scripts/y7adb.sh shell 'cat /data/local/tmp/y7s-cmd.log'
```

预期第一段：

```
=== executor ... uptime=...
uid=0(root) ...
Uid:	0	0	0	0
```

**`Uid: 0 0 0 0` 是唯一可信的判据。** `id` 显示 `uid=0` 只说明 `cred` 被改了，
`Uid` 行读的是 `real_cred`。

### 5. 用起来

主机侧客户端：

```bash
bash scripts/rb.sh <本地脚本> [超时秒]
```

它把脚本推到 `/data/local/tmp/y7s-req.sh`，等轮询器执行，取回输出增量。

```bash
$ bash scripts/rb.sh build/bridge/t1.sh 60
### start ... up=2012.38
hello-from-bridge
uid=0(root) ...
Uid:	0	0	0	0
### rc=0 end
```

## 为什么这条通道值钱

- **不依赖引导链**：链只有 25%～50% 成功率、一次七分钟；通道建立后可以反复用。
- **凭据完整**：`ptrace`、`process_vm_writev` 这些检查全过。
- **可以随时改**：轮询器脚本在 `/data/local/tmp`，`adb shell` 直接改，不用重启。

## 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| 管理器提示「刷写失败」 | `customize.sh` 里有 `exit` | 去掉 `exit` |
| 日志里 `Uid: 2000 ...` | `customize.sh` 没走管理器安装路径 | 确认是从管理器安装，不是手工执行 |
| 通道第一次能用，之后不响应 | 某条请求挂住，轮询器被占死 | 重装模块（新版 `customize.sh` 会清旧轮询器） |
| `rb.sh` 超时 | 轮询器没起 | 查 `/data/local/tmp/y7s-cmd.log` 是否存在 |

## 下一步

通道可用 → [07 KernelSU 集成](./07-kernelsu.md)。
