# 参考：脚本清单

> 参考手册 ｜ 用来找「哪条命令对应主线哪一章」。

## 主线脚本

对应 [guide/](../guide/) 的九个阶段。

| 脚本 | 阶段 | 作用 |
|---|---|---|
| `y7adb.sh` | 01 | adb 封装，钉死单台设备；序列号从 `.env.local` 读 |
| `devlock.sh` | 01 | 设备访问串行化，多终端/多 agent 同时操作时防止互相打断 |
| `mod_build.sh` | 04 | 编译内核模块，产物在 `build/mod-<名>/` |
| `ksu_build.sh` | 04 | 编译 KernelSU 内核模块（含适配补丁） |
| `rootload.sh` | 04→05 | 一键：烘 slide → 打包镜像 → push → loopmount → insmod → 验 `dbg_rb` |
| `round5.sh` | 03 | 引导链驱动，内部按阶段推进并写状态文件 |
| `rb.sh` | 06 | root 命令桥客户端：投递脚本、取回输出增量 |
| `vmlinux_full.sh` | 02 | 从 boot 镜像提取完整 `vmlinux` |
| `auto_root.sh` | 03 | 无人值守循环发链（仅在明确需要时用，会反复重启设备） |

## 参考机型专用

这些脚本绑定 **X70 的几何常数**（`src/target_x70.h`）。换机型必须先把常数换成
目标机型实测值，否则落点是错的。参考机型参数见
[X70](./device-x70.md)。

| 脚本 | 依赖的常数 | 用途 |
|---|---|---|
| `g4rpc.py` | `target_x70.h` 全部 | 原语通道的 RPC 助手 |
| `run58l_chainB.py` | futex 残留几何 + greqs 载体 + misc 桥 | 完整链配方（NOSUID 清除 / 补丁 / holder / 结构链 / 写测试） |
| `run58l_disktruth.py` | 无（读盘面） | 盘面真相核对 + 全量 md5 门 |
| `run58l_rollback.py` | 应急回滚 |
| `run_experiment.sh` | 单实验封装 |
| `p104_park.sh` | 屏蔽模块目录的挡板脚本 |
| `manager_bootstrap_env.sh` | 管理器构建环境准备 |

## 归档

`scripts/archive/` 是迭代过程留下的历史版本：

- `chain1.sh` ~ `chain22.sh` — 引导链的逐版演进，编号越大越新
- `drive_root5.sh` ~ `drive_root22.sh` — 对应的无人值守驱动

**不要从归档里挑脚本跑。** 它们的常数与当前参考机型不一定匹配，
且部分版本会主动重启设备。要理解演进过程时读，要跑就用 `round5.sh`。

## 工具

`tools/` 下与主线直接相关的：

| 工具 | 阶段 | 作用 |
|---|---|---|
| `modpatch.py` | 04 | `--junk` 绕 CRC 校验、`--shift` 重定位结构体字段 |
| `und_abs.py` | 04 | 用当轮 slide 烘绝对地址 |
| `mk_ext2_xattr.py` | 04 | 把 `.ko` 打成带 `vendor_file` 标签的 ext2 镜像 |
| `patch_sym.py` | 04 | 把未导出符号钉成绝对地址（需要符号静态地址） |
| `vdis.py` | 02 | 反汇编设备 `vmlinux`，查函数与偏移 |
| `y7s_rootd.py` | 03/05 | daemon 主机侧客户端（`run` / `push` / `size` / `tail`） |

## daemon 支持的操作

通过 `y7s_rootd.py run "<命令>"` 调用，**不是任意 shell**：

```
cat <path>                       读文件
ls <dir>                          列目录
id                                当前上下文
insmod <path>                     装载内核模块
loopmount <img> <dir> <fst>       挂镜像
chmod <path> <mode>               改权限（mode 按十进制解析）
kill <pid>                        结束进程
push / size / tail                主机侧读写通道
```

`push` 与 `tail` 也作为 `y7s_rootd.py` 的子命令暴露：

```bash
python tools/y7s_rootd.py run "id"
python tools/y7s_rootd.py push <本地文件> <设备路径>
python tools/y7s_rootd.py tail <设备路径> <字节数>
```

daemon 客户端需要 `Y7S_PREFIX=debug.y7sf` 环境变量，否则会一直返回 `bad meta '-'`。
