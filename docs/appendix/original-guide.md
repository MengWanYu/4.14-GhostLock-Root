# GUIDE-4.14-ADAPT — GhostLock misc-bridge 家族 4.14 内核通用适配指引

（vivo X70 / PD2133 / MT6893 / 4.14.186 实战移植后的通用化整理。
原语链全程在 X70 上 30+ 个 boot、50+ 次崩溃取证验证。
本文档假设读者已持有目标设备的 boot 镜像/vmlinux。）

---

## 0. 适用范围与目标画像

| 维度 | 已验证 | 适配前提 |
|---|---|---|
| 内核 | 4.14.186 arm64 (VA39, SLUB) | 4.14.x arm64；5.x 需重推全部结构偏移 |
| KASLR | 开启（slide 实测 0x3.5G~0x8.7G 量级） | 必须有 slide 提取法（§3.1） |
| SELinux | Enforcing（vivo 定制域） | 需 state 页定位 + RW 别名通道（§3.8） |
| 镜像布局 | 静态 VA 0xFFFFFF8008080000 起 | 从 vmlinux 程序头重读 |
| usercopy | vivo 加固版（严格区间校验） | 原版 4.14 更宽松，纪律照旧（§8） |

**原语链全图**（每段的"原料→产物"）：

```
[1] GhostLock futex PI requeue
      3 线程编排 (waiter/owner/parent, CMP_REQUEUE_PI 循环至 EDEADLK)
      → 内核 rt_mutex_waiter 残留节点挂在 heap 栈窗
[2] ipv6 greqs stamp (setsockopt MCAST_JOIN_SOURCE_GROUP, 264B 拷贝)
      → 对 [1] 的栈窗写入伪造 rt_mutex_waiter (A-8/R/leaf/pi_tree 自指)
[3] misc-list 桥（两段布局）
      伪 fops 表落在栈窗 (T=W+0x50)，misc_open 走 owner@+0 / open@+0x60==0
      → 堆 file 继承 f_op/private_data → configfs pread/pwrite 桥
[4] 任意内核读写 kr/kw
      pread: pos = target-(W+0x50); pwrite: pos = target-(W+0x90)
      victim 侧执行（栈深 336 < 窗顶 408，零窗接触）
[5] cred 修补 → uid0
      rq->curr 捷径找 task → walk files/fdt → cred 直写
[6] 留守 daemon（服务模式）
      mwysc2.cmd 通道 + kr/kw/dump/probe RPC + 60s brbeat
[7] suid 助手 t00l4
      磁盘 4755 root:shell + MNT_NOSUID RAM 清除 → uid-only root
```

---

## 1. 移植总策略：先静态侦察，再动一个字节

强约束：
- **任何上机动作之前**，§3 的 12 项静态测量全部完成并双人复核（两次独立推法）。
- 帧深度（栈窗几何）用"逐帧加法 + pstore 定位"双验——X70 两次翻车都是帧和
  漏加/符号错（-0x60 STP 漏计、+0x30 in-frame 偏移忘回）。
- 第一个上机的二进制必须是 **G3 canary**（`main_x70.c` 骨架，无消费者臂），
  STOP-LINE 触发即回静态（§6）。
- **失败 boot 不复用**：任何崩溃后的同 boot 重发都是带毒 PASS（首轮 kread
  自伤即第 15 崩形）。挂死/崩溃 → adb reboot 换新 boot。

## 2. 设备差异分类：必改 vs 可复用

| 类别 | 内容 | 位置 |
|---|---|---|
| **必改（每设备）** | target_x70.h 全部常数；W 窗几何；SELinux state 页；RW 别名通道；slide 提取法；cred/task/files/file 结构偏移；pidhash 表与 golden | §3 |
| **方法复用** | GhostLock 编排、stamp 载体选型（greqs）、两段布局法、桥协议、LEAK+PARK、yield-first open 协议、RPC 通道 | 源码注释 |
| **OEM 特有（新目标重评估）** | vivo 杀面（uid0 open/fork/exec 双杀）、usercopy 加固、模式表/.vrs 策略文件、同名 vivo_daemon、msdc/ufshcd 私货 | 每设备重新侦察 |

## 3. 静态侦察 12 项配方（拿到 vmlinux 后照单完成）

每项给出"反编译哪个函数 → 推哪个值"。工具：IDA 9.0 + `_hmx.py`（headless
MCP，`python _hmx.py chain <<EOF` 批量喂）+ `_adrp_scan.py`（字符串引用扫描）。

1. **KASLR slide 提取**（上机项，§6 bring-up 顺带）：daemon 的 perf geo 法
   （samples min_ip → base/S0/W 三点自洽，见 g4_root 源 `[perf]` 行）。
   静态侧先备好 KIMAGE_TEXT_BASE_STATIC（vmlinux 程序头 p_vaddr）。
2. **rq->curr offset**：反编译 `__schedule`，找 `rq->curr` 读取（4.14 通用
   +0xB70，但 percpu 布局因 CONFIG 而异，必须实测）。同时拿
   `__per_cpu_offset` 静态地址（nm/symtab）。
3. **task->files**：反编译 `exit_files`（`files = task->files` 一读即得）。
   X70 实测 +0x818。
4. **files->fdt / fdarr**：反编译 `__alloc_fd` 或 `do_dup2`
   （`fdt = files->fdt` / `fdarr = fdt->fd`）。X70：+0x20 / +0x08。
5. **struct file 布局**：反编译 `do_dentry_open`（f_op 写入点）+
   `__fput`（f_inode 读点）。X70：dentry@+0x18、f_inode@+0x20、f_op@+0x28。
6. **cred 布局与 task->cred**：反编译 `commit_creds` +
   `prepare_creds`。注意 X70 的 4.14 在 task+0x618 附近（以实测为准）。
   uid/euid 写法见源码 in-kernel cred fix 段。
7. **pidhash**：反编译 `find_task_by_pid` / `alloc_pid`，拿 hash 表地址、
   shift、**golden 常数**（X70 的 0x61C8864680B583EB 是本内核实测值——
   hash 多数体 4.14 通用 jhash 族，但常数与 ns 拼法必须从本内核反汇编抄）。
   链结构：upid-64=first，first-0x688=task（version-specific，实测）。
8. **SELinux state 页**：`selinux_enforcing`/`selinux_state` 静态地址
   （symtab 或 kallsyms），记录 enforced bit 位（X70: state qword bit8）
   与页内偏移（X70: +0x900）。
9. **RW 别名通道**：X70 用 vivo 自带 fixmap 槽表（bm_pte@0xA1E8000，
   槽 VA 0xFFFFFFBEFEC00000-idx<<12，attr 0x68000000000F13）——这是 OEM
   私货，不可移植。通用替代序：(a) `set_memory_rw` 调用面改指针；
   (b) cred/目标若在堆（linear map），直接堆写免别名；(c) 造 PT 自映射
   （4.14 arm64 无 kpti 时 user pgd 可踩）。**选型原则：只读 .data 页
   才需要别名；堆指针直接写。**
10. **futex 几何**（ks 扫描器用）：`futex_init` 反编译拿 hashsize（X70
    实测 2048/mask 0x7FF——static 读 X2 寄存器别误读）；mm slab stride
    从 `kmem_cache_create("mm_struct"...)` 实参读。
11. **kptr / 环境探针**：`kptr_restrict`、`dmesg_restrict`、kallsyms
    可读性（uid0 前后各测一次）——决定 kallsyms 能否做符号源（X70：uid0
    后 daemon 预开 fd 可读全址）。
12. **OEM 守护画像**：ps -A 全表 + 重点进程 caps（CapBnd/NoNewPrivs/
    Seccomp）+ SELinux 域表。X70 关键事实：adbd 子代 SECBIT_NOROOT +
    CapBnd 0xc0 → suid 助手只能 uid-only root；满 cap 进程被用户态守护
    秒杀 → daemon 必须选"满了也不杀"的形态（X70: fork 自 init 的
    特权服务，misc 通道 fd 预开）。

## 4. 栈窗几何重推法（最容易翻车的一段）

stamp 载体（X70: ipv6 greqs，264B 拷贝）落点 dst = S0-0x2A0（S0 = syscall
wrapper 入栈后的 SP）。重推步骤：

1. 选定载体 syscall（条件：拷贝源 0x10..0x108 区可全控、拷贝走
   `copy_from_user` 且目标在执行栈）。逐帧列**完整调用链**（X70: sys +
   common + udpv6 + ipv6 四帧 + do_ipv6 STP#-0x60），每帧减法逐项记账。
2. 与执行线程的 futex 残留几何比对：q@S0-0x258、rt_waiter@S0-0x210、
   hb@S0-0x1E8（X70 值）。窗口与 waiter 域必须全内含且**互不越界**
   （greqs+0x90..0xD8 ⊂ [S0-0x2A0, S0-0x198)）。
3. pstore 定位法验证：首轮 canary 故意 stamp 一个全 0xAA 段，若 IABT 则
   pstore 的栈回滚区能按 0xAA 特征定位真实落点，反推帧和误差。
4. **单窗两段布局**不可解时（X70 的教训：open/release 槽会踩 walk 清零
   域），改两段 stamp（同链同线程同帧 → 同落点），open 前置 stage-1、
   open 后立即 stage-2（yield→restage→op，勘误：无 yield 必被调度器
   拆窗）。

## 5. 构建与部署

```
# NDK r27c（禁 -static；零警告基线）
G:/ndk/android-ndk-r27c/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe \
  --target=aarch64-linux-android24 -O2 -Wall -o g4_root g4_root.c -lm
clang --target=aarch64-linux-android24 -O2 -Wall -o t00l4 t00l.c
clang --target=aarch64-linux-android24 -O2 -Wall -o wt5 wt5.c
```

部署纪律：
- push 后**必 chmod 755**（adb push 丢 exec 位，静默死）。
- 日志名代际唯一（g4_root_<tag>.log）——daemon 日志**跨 boot 累积**，
  锚点解析 grep 必 `tail -1`。
- 探活禁用 ps 进程名（OEM 常有同名系统进程，X70 的 vivo_daemon 教训）；
  用通道 probe：`echo 'probe #n' > mwysc2.cmd` → `cat mwysc.out` 看 ALIVE。
- RPC 同串会被 daemon 去重——尾加 `#n<seq>` nonce。
- 每 RPC 前 truncate 输出文件（kr 重试缺陷：不 truncate 静默丢 chunk）。

## 6. 上机 bring-up 序列（每新目标从零到 su）

```
S0  静态 12 项全绿 + target 头改完 + canary 编译过（host -fsyntax-only）
S1  push canary → G3 编排跑通（EDEADLK ≤32 次，无 panic）
    STOP-LINE：32 次无 EDEADLK / 10min 无进展 → 停，回静态
S2  stamp 定位验证（pstore 栈回滚法或 probe 值读回）
S3  G4 全链（daemon 形态）：uid0 判据 = id 三读 + /proc/self/status
S4  服务模式锚点固定（slide/task/pid 三锚入日志）
S5  MNT_NOSUID 清除（RAM 态！每 boot 必做，§7 配方）
S6  t00l4 留章（4755 root:shell 磁盘态）→ uid-only root 到手 = 达标线
S7  （可选）RW 别名通道 + SELinux Permissive/Enforcing 翻转
```

## 7. NOSUID 清除配方（每 boot 必跑，RAM 态）

t00l4 的 4755 是磁盘态，但 /data 挂载 nosuid 每 boot 重现。配方
（kr/kw 就绪后，见 scripts/run58l_chainB.py S4.5 段）：

```
daemon task+X_FILES → files → fdt(+0x20) → fdarr(+0x08) → fd[4]
  → file+0x10 (f_path.mnt) → mnt+0x10 (flags) → 清 bit0 (MNT_NOSUID)
```

自检：`./t00l4 -c id` 打出 `euid=0` 即通（否则报 not suid-root）。

## 8. 运行时纪律（勘误浓缩，全文见 ERRATA-QUICK.md）

1. **桥是消耗品**（勘误#79）：kr/kw 桥寿命几十次 RPC/数十分钟，与闲置
   无关。实验单窗口短平快；段间重发探针（直发 `./g4_root`）。
2. **LEAK+PARK**：伪 fops 的 close 永不尝试——任何进程退出 = fput forged
   fd = BLR panic。失败路径全部 leak fd + 永驻（v2.13 起实证 5h+ 稳定）。
3. **提权后永不 open/fork/exec**（OEM 杀面）：daemon 一切 I/O 走预开 fd
   （通道/kallsyms/pstore 三个 fd 开在提权前）。
4. **kr 禁 .text**：usercopy 校验按源地址域触发 BUG（X70 usercopy PAN
   两崩）。读代码区用本地 vmlinux；读镜像 .data 用本地 ELF（kr 对镜像
   数据页会截断）。
5. **禁区域扫描**：宿主侧链式 kr 逐跳小步；宽扫描撞加固即崩。
6. **三重判定**：块设备 write() 返回正值≠落盘。读回字节比对 + fsync
   返回值 + 全量 md5 门，缺一不可。**警惕页缓存幻觉**：fsync EIO 下
   缓冲读回命中脏页是假象（X70 崩#53 后重启读盘才定谳）。
7. **adb 抖动**：TimeoutExpired / no devices = 宿主抖动，重试自愈，
   不是设备死。脚本内建重试 + 退避。
8. **崩溃即换 boot**：pstore 拉档（红线）→ adb reboot → 重发。同 boot
   二次上机 = 带毒。

## 9. 崩溃取证速查（pstore 特征 → 根因）

| pstore 特征 | 根因 | 处置 |
|---|---|---|
| `pc=0x1/0x40/悬垂值` + `lr=__vfs_read+0x44` | 桥衰减：victim f_op 悬垂（#45/#52/#53/#54 四案） | 换 boot 重发；桥寿命纪律 |
| `usercopy: ... exposure attempt` | kr 指向 .text 或宽扫描（#44/#46） | kr 纪律 |
| IABT/SP-PC alignment @ BLR | fops 悬垂 / 伪表被拆 | LEAK+PARK 核查 |
| `Misc: null` configfs 链 | 桥窗污染（restage 缺 yield） | 两段 stamp 协议 |
| 探针静默死（无日志无进程） | exec 位丢失 / 窗几何错 | chmod 755；回静态 |

**每崩必拉 pstore**（/sys/fs/pstore/console-ramoops → 拷 /data/local/tmp
→ adb pull；Git Bash 下 pull 路径用 `./` 前缀防 MSYS 改写）。

## 10. 静态分析工具链

- `_hmx.py`：headless idalib MCP 客户端（chain 模式单开多调用；进程树
  自动清理防 worker 泄漏锁库；GUI 同开抢库禁）。i64 开启 ~30s/次。
- `_adrp_scan.py`：ELF 离线 ADRP+ADD/LDR 扫描（寄存器感知 16 窗配对 +
  字面池）——锁字符串/配置串的引用者定位。变体 `_58l_adrp_rs.py` 带
  symtab 符号化。
- **镜像区数据一律本地 ELF 读**（Python va2off 20 行脚本），kr 只测
  运行时值（symtab 无名符号/堆对象/填充区）。
- IDA 工具名注意：`lookup_funcs/decompile/xrefs_to/find_regex`（参数
  queries/addr 单复数各异，报 Invalid params 时先查 schema）。

## 11. 包内文件地图

```
src/g4_root_v221e.c   主 daemon（链路设计注释内嵌：v2.0→v2.21e 全演化）
src/main_x70.c        G3 canary 骨架（第一上机件）
src/t00l.c            suid 助手（uid-only root，容错 setres）
src/wt5.c             块写测试工具（无 O_TRUNC，fsync 判定）
src/target_x70.h      设备几何常数头（适配时逐项重测替换）
src/ks_x70.h          futex 扫描器头（hashsize/slab 参数实测法在注释）
src/v20_set.h         futex hash 纯集（运行时测量产物，方法照抄）
src/ks_reference.h    5.15 参考实现头（方法来源，勿直接编译）
scripts/g4rpc.py      RPC 助手（kr/kw 封装）
scripts/run58l_chainB.py   完整链配方（NOSUID/补丁/holder/结构链/写测试）
scripts/run58l_disktruth.py 盘面真相+md5 门配方
scripts/run58l_rollback.py  应急回滚配方
tools/_hmx.py         headless IDA MCP 客户端
tools/_adrp_scan.py   ADRP 离线扫描器
tools/_58l_adrp_rs.py ADRP 扫描器（多串+符号化变体）
```

## 12. 免责与边界

本套件为自有设备安全研究产物；结构偏移/常数与具体 OEM 内核构建强绑定，
任何新目标必须完整走 §3 静态侦察与 §6 bring-up，禁止直接套用 X70 常数。
操作伴随崩溃风险，目标设备数据请先备份。
