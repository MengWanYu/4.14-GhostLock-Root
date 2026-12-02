# ERRATA-QUICK — 崩溃取证与运行纪律速查卡

（适配新设备时先读一遍。每条均对应一次可复现的失败。）

## 桥生命周期

- **桥是消耗品**（#79）：kr/kw 桥寿命几十次 RPC / 数十分钟，与闲置、
  忙碌均无关（闲置 3h 衰减 #52；连续活跃也衰减 #53/#54）。
  → 实验设计成"单桥窗口短平快"；长实验分段，段间重发探针。
- **衰减形态恒定**：`pc=悬垂值/0x1/0x40`、`lr=__vfs_read+0x44`、
  victim 线程（g4rootmk svc）→ f_op 悬垂。见即换 boot，勿抢救。
- **LEAK+PARK**（v2.13 起）：伪 fops fd 永不 close；任何失败路径
  leak fd + 进程永驻。close = fput = BLR panic（#16 根因 B）。
- **yield-first**：restage 前必须 sched_yield（EL0 返回是抢占点，
  调度器会把两段 stamp 之间的窗拆了——12 系全灭的根因）。
- **open/close 永远 main 侧**（v2.8 定谳）：misc_open/close 调用链
  栈深超窗顶（408），victim 侧执行必扫窗。pread/pwrite 链 336 < 408
  才能留 victim 侧。

## kr/kw 纪律

- **kr 永不指向 .text**（#70）：vivo usercopy 加固按源地址域校验，
  kernel text 源 → report_usercopy BUG → 重启（#44/#46 两案）。
- **禁区域扫描**：链式 kr 逐跳小步走；宽扫描撞加固即崩（#46）。
- **镜像 .data 用本地 ELF 读**：kr 对镜像数据页只回 1 qword 后截断
  （victim 桥读镜像页不可靠，#58i 定谳）。kr 只测运行时值。
- **地址门**：[0xFFFFFF8000000000, 0xFFFFFFFF80000000) 之外全拒
  （#15：17 位 hex 打满 sscanf %lx → ULONG_MAX → pos 回绕 → PAN）。
  hex 位数 1..16 前置校验（crash-#15 guard，已在源码内）。
- **静态 VA 自动 +slide**：镜像窗口内地址 daemon 自动翻译，可直接贴
  IDA 静态地址。

## RPC 通道

- 同串命令只执行一次（去重）——尾加 `#n<seq>` nonce。
- 每 RPC 前 truncate 输出文件（不 truncate 会静默丢 chunk）。
- 探活用 probe（ALIVE uid=0），**禁 ps 进程名**（OEM 同名系统进程坑：
  vivo_daemon 是 vivo 自带进程的名字）。
- 通道文件用普通文件（mkfifo 在满 CapBnd 形态下会造出 SELinux 死锁
  节点——毒 FIFO 事故，跨重启持久）。
- adb 抖动（TimeoutExpired / no devices）= 宿主侧抖动，重试自愈，
  不是设备死。push 后必 chmod 755（丢 exec 位 = 静默死无日志）。

## OEM 杀面与 suid

- **提权后永不 open/fork/exec**（run-25 判决）：uid0 的 open 在
  vivo 用户态守护面前是杀面（0ms 内双杀）。daemon 一切 I/O 走预开 fd。
- **满 cap 进程被秒杀**：daemon 必须选"满 cap 也不杀"的宿主形态
  （X70: fork 自 init 的特权服务）。t00l4 反向设计成 uid-only root
  （CapEff=0）——活的 uid0 比死的满 cap 有用。
- **MNT_NOSUID 每 boot 重现**（#80）：RAM 态。清除链：daemon fd4 →
  f_path.mnt → mnt+0x10 flags 清 bit0。不清则 t00l4 报
  `not suid-root (mount nosuid?)`。
- **Enforcing 回滚验证陷阱**：Permissive 态下名字门不咬（fresh open
  仍过）；验证否决是否恢复必须先回 Enforcing。

## 数据操作三重判定

- `write()` 返回正值 ≠ 落盘（#69）。三重判定缺一不可：
  ① 读回字节比对 ② fsync 返回值 ③ 全量 md5 门。
- **页缓存幻觉**（#58L 定谳）：fsync EIO 下缓冲读回命中脏页是假象——
  "读回=写入值"不代表落盘。盘面真相 = drop_caches 后读或重启后读。
- rc 经管道传递会失真（`dd | tail` 后 `$?` 是 tail 的）——管道外取。
- 写区域纪律：只碰最可弃块（如分区尾块），全量 md5 门做零残留证明。

## 崩溃处置 SOP

1. 拉全 pstore（console-ramoops 262KB 档）→ 按特征归类（见 GUIDE §9）。
2. adb reboot 换新 boot——**同 boot 不复用**（带毒 PASS，#38）。
3. 新 boot 重发探针（直发 `./g4_root`），日志代际唯一 + 锚点 tail -1。
4. 崩因入勘误账；三次同因 → 停机上静态（STOP-LINE 纪律）。

## IDA / 静态侧

- headless idalib MCP：i64 开启 ~30s/次；GUI 与 headless 抢库勿同开；
  worker 泄漏会锁库（`_hmx.py` 内置进程树清理）。
- `search_text` 60s 超时不可用；`find immediate` 拒 64 位立即数——
  大扫描一律离线自写扫描器（_adrp_scan.py）。
- 工具参数名各异（queries/addr 单复数）——Invalid params 先查 schema。
- 锁字符串/配置串引用者定位：ADRP+ADD/LDR 离线扫描（寄存器感知配对）；
  引用为零≠无引用（可能运行时解密，勿在静态侧死磕）。
