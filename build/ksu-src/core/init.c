#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/workqueue.h>
#include <linux/moduleparam.h>

#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "policy/feature.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_observer.h"
#include "manager/throne_tracker.h"
#include "hook/syscall_hook_manager.h"
#include "hook/lsm_hook.h"
#include "runtime/ksud.h"
#include "runtime/ksud_boot.h"
#include "feature/sulog.h"
#include "supercall/supercall.h"
#include "ksu.h"
#include "infra/file_wrapper.h"
#include "selinux/selinux.h"
#include "hook/syscall_hook.h"
#include "feature/adb_root.h"
#include "feature/selinux_hide.h"
#include "feature/module_blacklist.h"
#include "feature/shell_su_adb_only.h"
#include "infra/symbol_resolver.h"
extern unsigned long ksu_koreloc_resolve(const char *name);
#include "preinit/preinit.h"

#include "manager/manager_identity.h"

/* y7s-adapt P65b: track_throne runs from the module init context
 * where filp_open fails silently (P38+P39 record) - retry the
 * manager-appid crown from a normal workqueue context. */
static void y7s_p65_throne_retry(struct work_struct *w);
static DECLARE_DELAYED_WORK(y7s_p65_throne_work, y7s_p65_throne_retry);
static int y7s_p65_throne_tries;
static void y7s_p65_throne_retry(struct work_struct *w)
{
	if (ksu_is_manager_appid_valid())
		return;
	if (++y7s_p65_throne_tries > 5) {
		pr_err("y7s P65: crown still invalid after retries, giving up");
		return;
	}
	pr_info("y7s P65: crown retry #%d", y7s_p65_throne_tries);
	track_throne(false);
	if (ksu_is_manager_appid_valid()) {
		pr_info("y7s P65: crown OK after retry #%d appid=%d",
			y7s_p65_throne_tries, (int)ksu_get_manager_appid());
		return;
	}
	schedule_delayed_work(&y7s_p65_throne_work, msecs_to_jiffies(10000));
}

#if defined(__x86_64__) && !defined(CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER)
#include <asm/cpufeature.h>
#include <linux/version.h>
#ifndef X86_FEATURE_INDIRECT_SAFE
#error "FATAL: Your kernel is missing the indirect syscall bypass patches!"
#endif
#endif

// workaround for A12-5.10 kernel
// Some third-party kernel (e.g. linegaeOS) uses wrong toolchain, which supports
// CC_HAVE_STACKPROTECTOR_SYSREG while gki's toolchain doesn't.
// Therefore, ksu lkm, which uses gki toolchain, requires this __stack_chk_guard,
// while those third-party kernel can't provide.
// Thus, we manually provide it instead of using kernel's
#if defined(CONFIG_STACKPROTECTOR) &&                                                                                  \
    (defined(CONFIG_ARM64) && defined(MODULE) && !defined(CONFIG_STACKPROTECTOR_PER_TASK))
#include <linux/stackprotector.h>
#include <linux/random.h>
unsigned long __stack_chk_guard __ro_after_init __attribute__((visibility("hidden")));

__attribute__((no_stack_protector)) void __init ksu_setup_stack_chk_guard()
{
    unsigned long canary;

    /* Try to get a semi random initial value. */
    get_random_bytes(&canary, sizeof(canary));
    canary ^= LINUX_VERSION_CODE;
    canary &= CANARY_MASK;
    __stack_chk_guard = canary;
}

__attribute__((naked)) int __init kernelsu_init_early(void)
{
    asm("mov x19, x30;\n"
        "bl ksu_setup_stack_chk_guard;\n"
        "mov x30, x19;\n"
        "b kernelsu_init;\n");
}
#define NEED_OWN_STACKPROTECTOR 1
#else
#define NEED_OWN_STACKPROTECTOR 0
#endif

struct cred *ksu_cred;
bool ksu_late_loaded;

#ifdef CONFIG_KSU_DEBUG
bool allow_shell = true;
#else
bool allow_shell = false;
#endif
module_param(allow_shell, bool, 0);

bool ksu_no_custom_rc = false;
module_param_named(norc, ksu_no_custom_rc, bool, 0);

#ifdef MODULE
bool ksu_bundled = false;
module_param_named(bundled, ksu_bundled, bool, 0);
#endif

extern uid_t ksu_manager_appid;
static unsigned long ksu_dbg_slide, ksu_dbg_sct, ksu_dbg_t42, ksu_dbg_ni;
static int ksu_dbg_mgr = -1, ksu_dbg_enf = -1;
module_param_named(dbg_slide, ksu_dbg_slide, ulong, 0444);
module_param_named(dbg_sct, ksu_dbg_sct, ulong, 0444);
module_param_named(dbg_t42, ksu_dbg_t42, ulong, 0444);
module_param_named(dbg_ni, ksu_dbg_ni, ulong, 0444);
module_param_named(dbg_mgr, ksu_dbg_mgr, int, 0444);
module_param_named(dbg_enf, ksu_dbg_enf, int, 0444);

int __init kernelsu_init(void)
{
    int ret;

    pr_info("welcome to KernelSU version " __stringify(KERNEL_SU_VERSION) ", package name " KSU_PACKAGE_NAME "\n");
#if defined(__x86_64__) && !defined(CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER)
    // If the kernel has the hardening patch, X86_FEATURE_INDIRECT_SAFE must be set
    if (!boot_cpu_has(X86_FEATURE_INDIRECT_SAFE)) {
        pr_alert("*************************************************************");
        pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
        pr_alert("**                                                         **");
        pr_alert("**        X86_FEATURE_INDIRECT_SAFE is not enabled!        **");
        pr_alert("**      KernelSU will abort initialization to prevent      **");
        pr_alert("**                     kernel panic.                       **");
        pr_alert("**                                                         **");
        pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
        pr_alert("*************************************************************");
        return -ENOSYS;
    }
#endif

#ifdef MODULE
    /* y7s-adapt P56: runtime layout report + device-true offset
     * derivation. The vendor fork REORDERED task_struct (donor
     * tasks@0x490 vs device 0x508 = +0x78; donor cred@0x730 vs
     * device 0x640 = -0xF0 - deltas are not uniform, per-field),
     * so the P55 range-gate at donor offsets read garbage and
     * parked the module inert on every load. After P55a removed
     * the sighand/thread mines no acceptance-critical path
     * derefs task_struct fields any more - REPORT-ONLY:
     * signature-scan the device-true comm/pid offsets, print
     * the whole layout picture, proceed ARMED. */
    {
        unsigned char *tsk = (unsigned char *)current;
        int o_comm = -1, o_pid = -1, i;
        pr_info("y7s P56: task=%px donor{pid=%d comm=%.16s fs=%px files=%px gl=%px sighand=%px}\n",
                current, current->pid, current->comm, current->fs,
                current->files, current->group_leader, current->sighand);
        for (i = 0x100; i < 0xB00; i += 4) {
            if (*(unsigned int *)(tsk + i) == 0x6d736e69U &&
                (*(unsigned int *)(tsk + i + 4) & 0xffffffU) == 0x00646fU) {
                o_comm = i;
                break;
            }
        }
        if (o_comm >= 0) {
            pr_info("y7s P56: comm@device=0x%x (donor 0x738, delta %+d)\n",
                    o_comm, o_comm - 0x738);
            for (i = (o_comm > 0x200 ? o_comm - 0x200 : 0x40); i <= o_comm - 8; i += 4) {
                int a = *(int *)(tsk + i);
                int b = *(int *)(tsk + i + 4);
                if (a > 1 && a == b && a < 4194304) {
                    o_pid = i;
                    break;
                }
            }
            if (o_pid >= 0)
                pr_info("y7s P56: pid==tgid@device=0x%x (donor 0x590) val=%d\n",
                        o_pid, *(int *)(tsk + o_pid));
            else
                pr_info("y7s P56: pid==tgid pair not found near comm\n");
        } else {
            pr_info("y7s P56: comm signature not found (not insmod?)\n");
        }
        pr_info("y7s P56: proceeding ARMED (layout report only)\n");
    }
    ksu_late_loaded = (current->pid != 1);
#else
    ksu_late_loaded = false;
#endif

#ifdef CONFIG_KSU_DEBUG
    pr_alert("*************************************************************");
    pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
    pr_alert("**                                                         **");
    pr_alert("**         You are running KernelSU in DEBUG mode          **");
    pr_alert("**                                                         **");
    pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
    pr_alert("*************************************************************");
#endif
    if (allow_shell) {
        pr_alert("shell is allowed at init!");
    }

    ksu_cred = prepare_creds();
    if (!ksu_cred) {
        pr_err("prepare cred failed!\n");
        return -ENOSYS;
    }

    pr_info("initializing symbol resolver\n");
    ksu_init_symbol_resolver();

    /* y7s-adapt P36: GhostLock F4 side-write 腐蚀修复 */
    {
        unsigned char *it = (unsigned char *)ksu_koreloc_resolve("init_task");
        if (it) {
            unsigned long p1_tasks = *(unsigned long *)(it + 0x508);
            unsigned char *p1 = (unsigned char *)(p1_tasks - 0x508);
            unsigned long *tn = (unsigned long *)(p1 + 0x648);
            unsigned char *c1 = (unsigned char *)(*(unsigned long *)(p1 + 0x640));
            if (tn[0] != tn[1]) {
                pr_info("KernelSU: y7s P36: repair pid1 thread_node.next 0x%lx -> 0x%lx\n",
                        tn[0], tn[1]);
                tn[0] = tn[1];
            }
            if (c1 && *(unsigned int *)(c1 + 8) != 0) {
                pr_info("KernelSU: y7s P36: repair pid1 cred.gid %x -> 0\n",
                        *(unsigned int *)(c1 + 8));
                *(unsigned int *)(c1 + 8) = 0;
            }
        }
    }

    ret = ksu_selinux_inode_init();
    if (ret) {
        put_cred(ksu_cred);
        ksu_cred = NULL;
        return ret;
    }

    ksu_syscall_hook_init();

    // Block modules early, before vendor modules are loaded in second stage.
    ksu_module_blacklist_init();

    ksu_feature_init();
    ksu_sulog_init();
    ksu_adb_root_init();
    ksu_lsm_hook_init();
    ksu_selinux_hide_init();
    ksu_shell_su_adb_only_init();

    ksu_supercalls_init();
    ksu_app_profile_init();

    if (ksu_late_loaded) {
        pr_info("late load mode, skipping kprobe hooks\n");

        apply_kernelsu_rules();
        cache_sid();
        setup_ksu_cred();
        y7s_p62_setup_permissive(); /* y7s-adapt P62: 策略无 ksu 域时按 PD2157 docs/05 降级 */

        // Grant current process (ksud late-load) root
        // with KSU SELinux domain before enforcing SELinux, so it
        // can continue to access /data/app etc. after enforcement.
        escape_to_root_for_init();

        ksu_allowlist_init();
        ksu_load_allow_list();

        ksu_syscall_hook_manager_init();

        ksu_throne_tracker_init();
        ksu_observer_init();
        ksu_file_wrapper_init();

        ksu_boot_completed = true;
        track_throne(false);
        if (!ksu_is_manager_appid_valid())
            schedule_delayed_work(&y7s_p65_throne_work, msecs_to_jiffies(5000));

        ksu_feature_apply_forced();

        if (!getenforce()) {
            pr_info("Permissive SELinux, enforcing\n");
            setenforce(true);
        }

    } else {
        ksu_syscall_hook_manager_init();

        ksu_allowlist_init();

        ksu_throne_tracker_init();

        ksu_ksud_init();

        ksu_preinit_init();

        ksu_file_wrapper_init();
    }

    /* y7s-adapt P38+P39: 状态外显 via module_param——filp_open 在模块 init
     * 上下文静默失败（IS_ERR 无痕）；sysfs 通道须跳过 kobject_del。 */
    do {
        unsigned long *sct = (unsigned long *)ksu_koreloc_resolve("sys_call_table");
        ksu_dbg_slide = ksu_koreloc_resolve("_text") - 0xffffff8008080800UL;
        ksu_dbg_sct = (unsigned long)sct;
        ksu_dbg_t42 = sct ? sct[42] : 0UL;
        ksu_dbg_ni = ksu_koreloc_resolve("sys_ni_syscall");
        ksu_dbg_mgr = (int)ksu_manager_appid;
        ksu_dbg_enf = (int)getenforce();
    } while (0);

    return 0;
}

void __exit kernelsu_exit(void)
{
    // Phase 1: Stop all hooks first to prevent new callbacks
    ksu_syscall_hook_manager_exit();

    ksu_supercalls_exit();

    if (!ksu_late_loaded) {
        ksu_ksud_exit();
        ksu_preinit_exit();
    }

    // Wait for any in-flight RCU readers (e.g. handler traversing allow_list)
    synchronize_rcu();

    // Phase 2: Now safe to release data structures
    ksu_observer_exit();

    ksu_throne_tracker_exit();

    ksu_allowlist_exit();

    ksu_shell_su_adb_only_exit();
    ksu_selinux_hide_exit();
    ksu_lsm_hook_exit();
    ksu_adb_root_exit();
    ksu_sulog_exit();
    ksu_feature_exit();
    ksu_module_blacklist_exit();

    put_cred(ksu_cred);
}

#if NEED_OWN_STACKPROTECTOR
module_init(kernelsu_init_early);
#else
module_init(kernelsu_init);
#endif
module_exit(kernelsu_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("weishu");
MODULE_DESCRIPTION("Android KernelSU");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 4, 0)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
#else
/* y7s-adapt: 4.14 无模块命名空间（MODULE_IMPORT_NS 是 5.4+ 宏） */
#endif
