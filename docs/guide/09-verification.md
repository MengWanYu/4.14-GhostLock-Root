# 09 端到端验收

> **阶段 9 / 9** ｜ 上一篇 [08 SELinux](./08-selinux.md) ｜ 回到 [文档地图](../README.md)
> **本章产出**：一份能复现的验收记录。
> **预计**：30 分钟

## 验收的原则

**只认外部观测，不认工具自述。**

安装器的 success、注入器的「inject success」、脚本的 `rc=0`，都只反映它们自己那一步。
真正的判据只有一个：从另一个进程读到的状态。

| 不算证据 | 是证据 |
|---|---|
| 管理器提示安装成功 | `/sys/module/kernelsu/parameters/dbg_rb` 可读 |
| `id` 显示 `uid=0` | `/proc/self/status` 的 `Uid: 0 0 0 0` |
| 注入器打印 success | `/proc/<zygote_pid>/maps` 里有对应段 |
| 脚本 `rc=0` | 目标文件内容符合预期 |

## 逐项清单

按顺序打勾。任一项不过，回到对应章节。

### A. 环境与设备

```bash
scripts/y7adb.sh devices
scripts/y7adb.sh shell 'cat /proc/uptime; getenforce'
```

- [ ] 只列出目标设备
- [ ] `uptime` 有数字且与上一轮对比连续（没有偷偷重启）
- [ ] `getenforce` 返回值符合预期

### B. 引导链

```bash
scripts/y7adb.sh shell 'cat /data/local/tmp/round-<TAG>.state | tail -2'
scripts/y7adb.sh shell 'getprop debug.y7sf.daemon'
```

- [ ] `STAGE=done`
- [ ] 属性值为 `i7rootd`

### C. 内核模块

```bash
Y7S_PREFIX=debug.y7sf python tools/y7s_rootd.py run \
  "cat /sys/module/kernelsu/parameters/dbg_rb"
```

- [ ] 返回 `dbg_rb=0`

### D. 真 root 通道

```bash
bash scripts/rb.sh build/bridge/verify.sh 60
```

```sh
# verify.sh
id
grep -E '^Uid:' /proc/self/status
getenforce
cat /proc/uptime
```

- [ ] `Uid: 0 0 0 0`（不是 `0 2000 2000 2000`）
- [ ] `getenforce` 符合预期

### E. KernelSU

```bash
scripts/y7adb.sh shell 'ls -la /data/adb/ksud'
scripts/y7adb.sh shell 'uiautomator dump /sdcard/ui.xml'
scripts/y7adb.sh shell 'grep -o "工作中[^<]*" /sdcard/ui.xml'
```

- [ ] `ksud` 存在且可执行
- [ ] 管理器显示 `工作中 [越狱模式]`

### F. 稳定性

- [ ] 连续做 3 条通道命令，全部有响应（通道没被占死）
- [ ] 观察 5 分钟，设备无自发重启

## 记录模板

把结果写成一段可复现的记录：

```markdown
### 验收 <日期>

| 项 | 结果 | 证据 |
|---|---|---|
| 设备 | IBRxxxxxxx / 4.14.186 | `adb get-state` |
| 开机基线 | uptime 2012 | 第 03 章记录 |
| 引导链 | done / i7rootd | `round-<TAG>.state` |
| 内核模块 | dbg_rb=0 | 参数读取 |
| 真 root | Uid: 0 0 0 0 | `/proc/self/status` |
| KernelSU | 工作中 [越狱模式] | uiautomator dump |
| SELinux | Permissive | `getenforce` |
| 稳定性 | 5 分钟无重启 | 观察 |

结论：<一句话>
```

## 不通过的常见原因

| 不过的项 | 先查 |
|---|---|
| B | 链被打断过 / keeper 残留 → 重启重来 |
| C | 第 04 章四道手术是否做全；slide 是否过期 |
| D | `customize.sh` 是否含 `exit`；是否从管理器安装 |
| E | 三件套签名与版本是否配套 |
| F | 通道里是否跑过阻塞命令 |

## 收尾

验收通过后：

1. 把偏移量表、slide 获取方法、踩到的坑补进 `docs/reference/`，下一个人才不用重来。
2. 设备长时间不用时，把屏幕超时设回正常值，避免烧屏。
3. 记住这条硬约束：**内核模块不持久，下次开机要从第 03 章重来**。
   想彻底去掉这一步，见 [附录：原始长文](../appendix/original-guide.md) 里关于
   改 boot 分区让 init 早期装载的讨论。
