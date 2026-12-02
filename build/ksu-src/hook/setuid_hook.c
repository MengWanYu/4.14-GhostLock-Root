#include <linux/compiler.h>
#include <linux/version.h>
#include <linux/slab.h>
#include <linux/task_work.h>
#include <linux/thread_info.h>
#include <linux/seccomp.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "policy/allowlist.h"
#include "hook/setuid_hook.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_identity.h"
#include "infra/seccomp_cache.h"
#include "supercall/supercall.h"
#include "hook/tp_marker.h"
#include "feature/kernel_umount.h"

extern int ksu_dbg_resuid;   /* y7s-adapt P67: supercall.c */

int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)
{
    ksu_dbg_resuid++;   /* y7s-adapt P67: hook fired */
    pr_info("y7s P42: setresuid old=%d new=%d mgr=%d\n",
            old_uid, new_uid, (int)ksu_get_manager_appid());
    // we rely on the fact that zygote always call setresuid(3) with same uids

    if (unlikely(is_uid_manager(new_uid))) {
        /* y7s-adapt P54: vendor task_struct layout differs - the
         * sighand/seccomp block produced a wild spinlock
         * (boot37: _raw_spin_lock_irq at 0x808). It only serves
         * the soft-reboot seccomp cache - bypassed. */
        ksu_install_fd();
        return 0;
    }

    /* y7s-adapt P54: same task_struct layout disease - the
     * seccomp/tracepoint flags are bypassed; umount handling
     * stays. */

    // Handle kernel umount
    ksu_handle_umount(old_uid, new_uid);

    return 0;
}

void __init ksu_setuid_hook_init(void)
{
    ksu_kernel_umount_init();
}

void __exit ksu_setuid_hook_exit(void)
{
    pr_info("ksu_core_exit\n");
    ksu_kernel_umount_exit();
}
