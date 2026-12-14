# 05 模块装载

> **阶段 5 / 9** ｜ 上一篇 [04 LKM 构建](./04-module-build.md) ｜ 下一篇 [06 真 root 通道](./06-root-shell.md)
> **本章产出**：KSU 模块已装载，`dbg_rb` 可读。
> **预计**：30 分钟

## 前置

- 第 03 章的 daemon 在位（`getprop debug.y7sf.daemon` 非空）
- 第 04 章的镜像已生成
- 设备**没有**在两次操作之间重启过（读 `/proc/uptime` 核对）

## 步骤

### 1. 推到设备

```bash
scripts/y7adb.sh push build/<名>.img /sdcard/<名>.img
```

### 2. 挂载

```bash
Y7S_PREFIX=debug.y7sf python tools/y7s_rootd.py run \
  "loopmount /data/media/0/<名>.img /dev/<tag> ext2"
```

预期：`loopmount ok dev=/dev/block/loopN tgt=/dev/<tag> fst=ext2 dat=seclabel`

**路径必须是 `/data/media/0/...`，不能用 `/sdcard/...`。**
用 `/sdcard/` 会返回 `rc=0`，然后你得到一个空目录——这是本仓最容易踩的一个坑。

### 3. 装载

```bash
Y7S_PREFIX=debug.y7sf python tools/y7s_rootd.py run \
  "insmod /dev/<tag>/<名>-y7s.ko"
```

预期：`rc=0`，无输出。

### 4. 验证

```bash
Y7S_PREFIX=debug.y7sf python tools/y7s_rootd.py run \
  "cat /sys/module/kernelsu/parameters/dbg_rb"
```

预期：`dbg_rb=0`。

这条是整个流程里最关键的判据：**读得到这个参数，就说明模块真的在核心里跑起来了**，
而不是"文件传上去了"。

## 一键完成

```bash
bash scripts/rootload.sh <slide_base> <tag>
```

它把上面四步串起来，最后一行打印 `dbg_rb=`。看到 `dbg_rb=0` 就成了。

## 装载之后可以做什么

模块在位时，KernelSU 的超级调用、`ksud` 的四个开机执行点、管理器通信才成立。
所以第 06、07 章都依赖本条 `dbg_rb` 可读。

## 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| `loopmount ok` 但目录空 | 用了 `/sdcard/` 路径 | 改 `/data/media/0/` |
| `insmod` 返回非 0 | 第 04 章四道手术没做全 | 回去补 |
| `dbg_rb` 读不到 | 模块没真正加载 | 确认 `insmod` 返回 0，且设备没重启过 |
| 装载后设备复位 | slide 不对 | 重读 slide 重新烘，一次开机只试一次 |
| `loopmount` 报 device busy | 上一次挂载残留 | 换一个 tag 名 |

## 关于「一次开机只试一次」

模块不能卸载（`rmmod` 在该配置下不可用）。所以一次开机内装载失败，状态就不可复位，
只能重启。这也是为什么第 03 章的链不能省——每次开机都要重新拿 daemon。

## 下一步

`dbg_rb=0` → [06 真 root 通道](./06-root-shell.md)。
