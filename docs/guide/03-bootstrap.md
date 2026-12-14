# 03 引导链

> **阶段 3 / 9** ｜ 上一篇 [02 静态侦察](./02-recon.md) ｜ 下一篇 [04 LKM 构建](./04-module-build.md)
> **本章产出**：一个在位的内核命令通道（`daemon`），能读写内核内存、能 `insmod`。
> **预计**：1 小时（含若干次重试）

## 这一章解决什么

你没有 root，但需要一个能执行内核级操作的立足点。引导链的作用就是**用一次内存破坏，
换来一个可复用的内核命令通道**。之后所有工作都通过这个通道做，不再碰原语。

## 链路结构

```
host 侧驱动
  └─ adb shell → 设备侧链脚本
        ├─ phase1  原语触发，拿到写指针与内核基址（slide）
        ├─ verify  读回特征值，确认通道真的通
        ├─ f2a     读 pid1 的 task 节点
        ├─ f4      读 pid1 的 cred 指针
        └─ f5      加冕：把 root cred 写进目标进程
              → 目标进程变成 i7rootd，daemon 上线
```

链脚本自己写状态文件，格式固定：

```
STAGE=start
STAGE=phase1_ok kpid=<pid>
STAGE=verify_ok
STAGE=f2a_ok L=<slide_base>
STAGE=f4_ok cred=<ptr>
STAGE=READY slide_base=<slide_base> kpid=<pid>
STAGE=done
```

任何一步失败会写 `STAGE=FAIL <原因>` 并退出。**看到 FAIL 就停，不要重发。**

## 怎么跑

```bash
# 1. 清设备锁
rmdir /tmp/y7s-device.lock.d 2>/dev/null

# 2. 记录开机基线，后面要核对设备有没有偷偷重启
scripts/y7adb.sh shell 'cat /proc/uptime'

# 3. 发链（后台跑，别让 adb 会话挂住它）
scripts/y7adb.sh shell \
  'setsid sh /data/local/tmp/round5.sh <TAG> </dev/null >/dev/null 2>&1 & exit 0'

# 4. 每 2 分钟读一次状态
scripts/y7adb.sh shell 'cat /data/local/tmp/round-<TAG>.state; getprop debug.y7sf.daemon'
```

参考实现：`scripts/round5.sh`（驱动）、`scripts/chain*.sh`（设备侧链本体）。
链的具体实现与设备强绑定，编号越大越新；以你自己能跑通的那版为准。

## 成功的判据

```bash
scripts/y7adb.sh shell 'cat /data/local/tmp/round-<TAG>.state | tail -2; getprop debug.y7sf.daemon'
```

预期：

```
STAGE=done
i7rootd
```

两条同时成立才算成功。只有 `STAGE=done` 而属性的空，说明 daemon 没活。

## daemon 能做什么

命令通道支持固定几类操作，不是任意 shell：

| 操作 | 用途 |
|---|---|
| `cat <path>` | 读文件 |
| `ls <dir>` | 列目录 |
| `id` | 确认上下文 |
| `insmod <path>` | 装载内核模块 |
| `loopmount <img> <dir> <fst>` | 挂镜像 |
| `chmod <path> <mode>` | 改权限（**mode 按十进制解析**） |
| `kill <pid>` | 结束进程 |
| `push` / `size` / `tail` | 主机侧读写通道 |

主机侧客户端：`tools/y7s_rootd.py`。

```bash
Y7S_PREFIX=debug.y7sf python tools/y7s_rootd.py run "id"
Y7S_PREFIX=debug.y7sf python tools/y7s_rootd.py push <本地文件> <设备路径>
```

## 纪律

1. **一次开机只验证一个假设。** daemon 起来后状态不可复位，链失败过的那次开机不要重试。
2. **不要中途打断链。** 打断会留下 keeper 进程拿着野指针反复写内核内存，
   几分钟后触发看门狗硬复位。
3. **记录 slide。** `STAGE=f2a_ok L=...` 里的值就是本次开机的 slide base，
   第 04 章烘模块要用。它只在本次开机有效。

## 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| `STAGE=FAIL phase1` | 原语没触发 | 回 02 复核偏移量与栈窗几何 |
| `STAGE=FAIL crown` | 加冕目标进程没变成 `i7rootd` | 检查 pid 是否仍存活 |
| 状态文件不存在 | 链脚本没起来 | 确认脚本路径、权限、`setsid` 是否生效 |
| 设备几分钟后自己重启 | 被打断，keeper 残留 | 重启设备，重新发一条完整的链 |
| adb 中途掉线但 uptime 连续 | USB 瞬断，不是崩溃 | 直接继续读状态 |

## 下一步

`STAGE=done` + `i7rootd` 都在 → 记住 slide base，进 [04 LKM 构建](./04-module-build.md)。
