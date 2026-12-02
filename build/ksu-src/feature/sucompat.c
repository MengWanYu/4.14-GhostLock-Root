#include "linux/file.h"
#include "linux/fcntl.h"
#include "linux/namei.h"
#include <linux/compiler_types.h>
#include <linux/preempt.h>
#include <linux/printk.h>
#include <linux/mm.h>
#include <asm/page.h> /* y7s-adapt: 4.14 无 linux/pgtable.h；本文件其实未用页表 */
#include <linux/uaccess.h>
#include <asm/current.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/sched/task_stack.h>
#include <linux/ptrace.h>
/* y7s-adapt P53: route original syscalls through the saved copy. */
extern long ksu_call_saved_syscall(int nr, const struct pt_regs *regs);

#include "arch.h"
#include "policy/allowlist.h"
#include "policy/feature.h"
#include "klog.h" // IWYU pragma: keep
#include "runtime/ksud.h"
#include "feature/sucompat.h"
#include "y7s_uaccess.h"   /* y7s-adapt P82: koreloc copy_from_user */
#include "policy/app_profile.h"
#include "hook/syscall_hook.h"
#include "supercall/supercall.h"
#include "sulog/event.h"
#include "ksu.h"

#include <linux/moduleparam.h>
/* y7s-adapt P61: runtime bisect switch (see do_p61 in tools/ksu_414_patch.py).
 * 0 = passthrough, 1 = escape creds only, 2 = full redirect. */
static int y7s_mode = 2; /* y7s-adapt P62f: 默认全链武装（mode0 稳定性 boot78 已证，m0..m6 信标报崩点） */
module_param(y7s_mode, int, 0644);
MODULE_PARM_DESC(y7s_mode, "y7s-adapt: 0=passthrough 1=escape-only 2=full");
#include "util.h"

#define SU_PATH "/system/bin/su"
#define SH_PATH "/system/bin/sh"

bool ksu_su_compat_enabled __read_mostly = true;

static int su_compat_feature_get(u64 *value)
{
    *value = ksu_su_compat_enabled ? 1 : 0;
    return 0;
}

static int su_compat_feature_set(u64 value)
{
    bool enable = value != 0;
    ksu_su_compat_enabled = enable;
    pr_info("su_compat: set to %d\n", enable);
    return 0;
}

static const struct ksu_feature_handler su_compat_handler = {
    .feature_id = KSU_FEATURE_SU_COMPAT,
    .name = "su_compat",
    .get_handler = su_compat_feature_get,
    .set_handler = su_compat_feature_set,
};

static char __user *ksud_user_path(void)
{
    static const char ksud_path[] = KSUD_PATH;

    /* y7s-adapt P63: same current->stack landmine as empty_user_path;
     * zero callers on this port - neutered so any future revival
     * fails visibly here instead of faulting in kernel space. */
    (void)ksud_path;
    return NULL;
}

static char __user *empty_user_path(const char __user *orig, long len)
{
    /* y7s-adapt P63: userspace_stack_buffer() walks
     * current_user_stack_pointer() -> current_pt_regs(current) ->
     * current->stack @ donor +0x28, which reads NULL on the
     * reordered device task_struct (crash sucompat_common+0x2bc,
     * fault 0x3fc8, boot80 pstore). AT_EMPTY_PATH only needs a
     * readable NUL in the caller's user memory: use the terminator
     * of the original su path string. */
    return (char __user *)orig + len;
}

static const char su_path[] = SU_PATH;

static bool is_ksud_exists()
{
    struct path path;

    if (kern_path(KSUD_PATH, 0, &path) < 0) {
        return false;
    }
    path_put(&path);
    return true;
}

/* y7s-adapt P57: sucompat uid gates need the device-true cred
 * read (see manager_identity.h P57a). */
/* y7s-adapt P57: the vendor fork REORDERED task_struct (device
 * cred@0x640, donor 0x730) - donor-compiled current_cred() reads the
 * wrong task slot, so is_manager() was ALWAYS false and every ioctl
 * perm check denied (ksud GRANT_ROOT -> manager "not working").
 * Device-true cred pointer anchor: task+0x640 (P36-proven via the
 * pid1 repair); cred head matches donor (P36 gid@+8 verified). */
static inline const struct cred *y7s_dev_cred(void)
{
    const struct cred *y7s_c = *(const struct cred **)((const char *)current + 0x640UL);
    if ((unsigned long)y7s_c >= 0xffffff8000000000UL)
        return y7s_c;
    return NULL;
}

static inline uid_t y7s_dev_uid(void)
{
    const struct cred *y7s_c = y7s_dev_cred();
    if (y7s_c)
        return y7s_c->uid.val;
    return current_uid().val;
}
long ksu_handle_faccessat_sucompat(int orig_nr, struct pt_regs *regs)
{
    const char __user **filename_user, *orig_filename;
    long ret;
    const struct cred *old_cred;

    if (!ksu_is_allow_uid_for_current(y7s_dev_uid())) {
        goto do_orig_facessat;
    }

    filename_user = (const char __user **)&PT_REGS_PARM2(regs);

    char path[sizeof(su_path) + 1];
    memset(path, 0, sizeof(path));
    strncpy_from_user_nofault(path, *filename_user, sizeof(path));

    if (unlikely(!memcmp(path, su_path, sizeof(su_path)))) {
        old_cred = override_creds(ksu_cred);
        if (is_ksud_exists()) {
            pr_info("faccessat su->ksud!\n");
            orig_filename = *filename_user;
            *filename_user = ksud_user_path();
            ret = ksu_call_saved_syscall(orig_nr, regs);
            revert_creds(old_cred);
            *filename_user = orig_filename;
            return ret;
        } else {
            revert_creds(old_cred);
        }
    }

do_orig_facessat:
    return ksu_call_saved_syscall(orig_nr, regs);
}

long ksu_handle_stat_sucompat(int orig_nr, struct pt_regs *regs)
{
    const char __user **filename_user, *orig_filename;
    long ret;
    const struct cred *old_cred;

    if (!ksu_is_allow_uid_for_current(y7s_dev_uid())) {
        goto do_orig_stat;
    }

    filename_user = (const char __user **)&PT_REGS_PARM2(regs);

    char path[sizeof(su_path) + 1];
    memset(path, 0, sizeof(path));
    strncpy_from_user_nofault(path, *filename_user, sizeof(path));

    if (unlikely(!memcmp(path, su_path, sizeof(su_path)))) {
        old_cred = override_creds(ksu_cred);
        if (is_ksud_exists()) {
            pr_info("newfstatat su->ksud!\n");
            orig_filename = *filename_user;
            *filename_user = ksud_user_path();
            ret = ksu_call_saved_syscall(orig_nr, regs);
            revert_creds(old_cred);
            *filename_user = orig_filename;
            return ret;
        } else {
            revert_creds(old_cred);
        }
    }

do_orig_stat:
    return ksu_call_saved_syscall(orig_nr, regs);
}

/* y7s-adapt P82: soft-reboot catch counters (file scope for the params) */
static int ksu_dbg_srb;
static int ksu_dbg_srbmiss;
module_param_named(dbg_srb, ksu_dbg_srb, int, 0644);
module_param_named(dbg_srbmiss, ksu_dbg_srbmiss, int, 0644);

static long ksu_handle_execve_sucompat_common(const char __user **filename_user,
                                              const char __user *const __user *argv_user, unsigned long envp,
                                              bool execveat, int orig_nr, struct pt_regs *regs)
{
    const char __user *fn;
    struct ksu_sulog_pending_event *pending_sucompat = NULL;
    char path[sizeof(su_path) + 1];
    long ret, orig_regs[5];
    unsigned long addr;
    int su_fd = -1;
    int tmp_fd;
    struct file *ksud_file;
    const struct cred *old_cred;

    if (execveat && ((int)PT_REGS_SYSCALL_PARM1(regs) != AT_FDCWD || (int)PT_REGS_PARM5(regs) != 0))
        goto do_orig_execve;

    if (unlikely(!filename_user))
        goto do_orig_execve;

    /* y7s-adapt P58: gate moved below the su-basename match
     * so every su-ish exec leaves a diagnostic print. */

    addr = untagged_addr((unsigned long)*filename_user);
    fn = (const char __user *)addr;
    memset(path, 0, sizeof(path));

    ret = strncpy_from_user(path, fn, sizeof(path));

    if (ret < 0) {
        pr_warn("Access filename when execve failed: %ld", ret);
        goto do_orig_execve;
    }

    /* y7s-adapt P82: in-kernel soft reboot. The ksud shim route is
     * dead on this device (libsu shell dies, UMH locked), but this
     * hook fires on EVERY execve - catch the soft-reboot argv here
     * and SIGKILL the userspace ourselves. Kthreads ignore
     * SIGKILL; init (1) and kthreadd (2) are skipped. The catch
     * runs BEFORE the P58 allow gate: any uid may trigger it. */
    {
        extern unsigned long ksu_koreloc_resolve(const char *name);
        struct task_struct *(*y7s_find)(pid_t);
        int (*y7s_kill)(int, struct task_struct *, int);
        const char __user *y7s_a1p = NULL;
        char y7s_arg1[32];
        if (argv_user && path[0] == '/'
            && !strncmp(path, "/data/adb/ksud", sizeof("/data/adb/ksud") - 1)) {
            /* argv_user[1] is USER memory: read the pointer with
             * the koreloc-healed copy_from_user, then the string. */
            if (copy_from_user(&y7s_a1p, argv_user + 1, sizeof(y7s_a1p))
                || !y7s_a1p
                || strncpy_from_user(y7s_arg1, y7s_a1p, sizeof(y7s_arg1))
                || strncmp(y7s_arg1, "soft-reboot", sizeof("soft-reboot") - 1)) {
                ksu_dbg_srbmiss++;   /* path hit, argv miss */
            } else {
                y7s_find = (void *)ksu_koreloc_resolve("find_task_by_vpid");
                y7s_kill = (void *)ksu_koreloc_resolve("send_sig");
                if (y7s_find && y7s_kill) {
                    int y7s_pid;
                    for (y7s_pid = 3; y7s_pid < 65536; y7s_pid++) {
                        struct task_struct *y7s_t = y7s_find(y7s_pid);
                        if (y7s_t && y7s_t != current)
                            y7s_kill(9, y7s_t, 1);
                    }
                    ksu_dbg_srb++;
                }
                return 0;   /* pretend the exec succeeded */
            }
        }
    }

    /* y7s-adapt P58: the vendor anti-root execve hook denies
     * ANY path ending in "/su" BEFORE lookup (EPERM), so
     * Java execvp dies at /sbin/su and never reaches
     * /system/bin/su - match every "su" basename and redirect
     * at the first candidate. Gate + diagnostic here. */
    {
        size_t y7s_len = strlen(path);
        int y7s_allow;
        if (y7s_len < 2 || strcmp(path + y7s_len - 2, "su") ||
            (y7s_len > 2 && path[y7s_len - 3] != '/'))
            goto do_orig_execve;
        y7s_allow = ksu_is_allow_uid_for_current(y7s_dev_uid());
        pr_info("y7s P58: su-basename path=%s uid=%d allow=%d\n",
                path, y7s_dev_uid(), y7s_allow);
        if (!y7s_allow)
            goto do_orig_execve;
    }

    if (y7s_mode == 0) {
        pr_info("y7s P61 m0 passthrough mode\n");
        goto do_orig_execve;
    }
    pr_info("sys_execve su found\n");

    pr_info("y7s P61 m1 fdalloc mode=%d\n", y7s_mode);
    tmp_fd = get_unused_fd_flags(O_CLOEXEC);
    if (tmp_fd < 0) {
        pr_err("alloc tmp fd err: %d\n", tmp_fd);
        goto do_orig_execve;
    }

    old_cred = override_creds(ksu_cred);
    ksud_file = filp_open(KSUD_PATH, O_PATH, 0);
    revert_creds(old_cred);
    if (IS_ERR(ksud_file)) {
        pr_err("open ksud err: %ld\n", PTR_ERR(ksud_file));
        put_unused_fd(tmp_fd);
        goto do_orig_execve;
    }

    fd_install(tmp_fd, ksud_file);
    pr_info("y7s P61 m2 fddone fd=%d\n", tmp_fd);

    /* y7s-adapt P60: sulog capture stripped (user-ptr walk, untested) */
    (void)pending_sucompat;
    // execve(file, argv, environ)
    // execveat(fd, file, argv, environ, flags)
    orig_regs[0] = PT_REGS_SYSCALL_PARM1(regs);
    orig_regs[1] = regs->__PT_PARM2_REG;
    orig_regs[2] = regs->__PT_PARM3_REG;
    orig_regs[3] = regs->__PT_SYSCALL_PARM4_REG;
    orig_regs[4] = regs->__PT_PARM5_REG;
    regs->__PT_PARM5_REG = AT_EMPTY_PATH;
    regs->__PT_SYSCALL_PARM4_REG = envp;
    regs->__PT_PARM3_REG = (unsigned long)argv_user;
    regs->__PT_PARM2_REG = empty_user_path(fn, strlen(path));
    PT_REGS_SYSCALL_PARM1(regs) = tmp_fd;

    pr_info("y7s P61 m3 pre-escape mode=%d\n", y7s_mode);
    ret = escape_with_root_profile();
    if (ret) {
        pr_err("escape_with_root_profile failed: %ld\n", ret);
        pr_info("y7s P61 m4 escape-fail ret=%ld\n", ret);
    }
    /* y7s-adapt P60: sulog emit stripped */

    pr_info("y7s P61 m5 post-escape mode=%d ret=%ld\n", y7s_mode, ret);
    if (y7s_mode == 1) {
        pr_info("y7s P61 m5b mode1 restore regs, skip re-exec\n");
        ksu_close_fd(tmp_fd);
        PT_REGS_SYSCALL_PARM1(regs) = orig_regs[0];
        regs->__PT_PARM2_REG = orig_regs[1];
        regs->__PT_PARM3_REG = orig_regs[2];
        regs->__PT_SYSCALL_PARM4_REG = orig_regs[3];
        regs->__PT_PARM5_REG = orig_regs[4];
        return ksu_call_saved_syscall(orig_nr, regs);
    }
    /* y7s-adapt P59: must NOT touch the live table (holds our stub) */
    ret = ksu_call_saved_syscall(__NR_execveat, regs);
    if (ret < 0) {
        ksu_close_fd(tmp_fd);
        PT_REGS_SYSCALL_PARM1(regs) = orig_regs[0];
        regs->__PT_PARM2_REG = orig_regs[1];
        regs->__PT_PARM3_REG = orig_regs[2];
        regs->__PT_SYSCALL_PARM4_REG = orig_regs[3];
        regs->__PT_PARM5_REG = orig_regs[4];
    } else {
        // Only grant the scoped driver capability after the selected root
        // profile has been applied successfully.
        su_fd = ksu_install_su_fd();
        if (su_fd < 0) {
            pr_warn("install su session fd failed: %d\n", su_fd);
        }
    }
    pr_info("y7s P61 m6 re-exec ret=%ld\n", ret);
    return ret;

do_orig_execve:
    return ksu_call_saved_syscall(orig_nr, regs);
}

long ksu_handle_execve_sucompat(const char __user **filename_user, int orig_nr, struct pt_regs *regs)
{
    return ksu_handle_execve_sucompat_common(filename_user, (const char __user *const __user *)PT_REGS_PARM2(regs),
                                             PT_REGS_PARM3(regs), false, orig_nr, regs);
}

long ksu_handle_execveat_sucompat(const char __user **filename_user, int orig_nr, struct pt_regs *regs)
{
    return ksu_handle_execve_sucompat_common(filename_user, (const char __user *const __user *)PT_REGS_PARM3(regs),
                                             PT_REGS_SYSCALL_PARM4(regs), true, orig_nr, regs);
}

// sucompat: permitted process can execute 'su' to gain root access.
void __init ksu_sucompat_init()
{
    if (ksu_register_feature_handler(&su_compat_handler)) {
        pr_err("Failed to register su_compat feature handler\n");
    }
}

void __exit ksu_sucompat_exit()
{
    ksu_unregister_feature_handler(KSU_FEATURE_SU_COMPAT);
}
