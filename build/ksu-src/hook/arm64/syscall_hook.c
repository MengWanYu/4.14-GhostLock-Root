#ifdef __aarch64__

#include "../syscall_hook.h"

#include <linux/kallsyms.h>
#include <linux/mutex.h>
#include <asm/cacheflush.h>
#include "infra/symbol_resolver.h"
#include "../patch_memory.h"
#include "arch.h"
#include <linux/moduleparam.h>   /* y7s-adapt P83: dbg_rb/dbg_rbfwd params */
#include "y7s_uaccess.h"   /* y7s-adapt P83: koreloc copy_to_user */
#include "supercall/supercall.h"   /* y7s-adapt P83: ksu_install_fd */
#include "util.h"   /* y7s-adapt P83: ksu_close_fd */
#include "klog.h" // IWYU pragma: keep

syscall_fn_t *ksu_syscall_table = NULL;
int ksu_dispatcher_nr = -1;

// Hook registration table — read with READ_ONCE from tracepoint/dispatcher
// context, written with WRITE_ONCE from init/exit context.
static ksu_syscall_hook_fn syscall_hooks[__NR_syscalls];

// Track all hooked syscall entries for restoration.
// Protected by hooked_entries_lock.
struct syscall_hook_entry {
    int nr;
    syscall_fn_t orig;
};

static DEFINE_MUTEX(hooked_entries_lock);
static struct syscall_hook_entry hooked_entries[16];
static int hooked_count = 0;

static int patch_syscall_table(int nr, syscall_fn_t fn)
{
    if (ksu_syscall_table == NULL)
        return -ENOENT;
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;

    pr_info("patch syscall %d, 0x%lx -> 0x%lx\n", nr, (unsigned long)READ_ONCE(ksu_syscall_table[nr]),
            (unsigned long)fn);

    if (ksu_patch_text(&ksu_syscall_table[nr], &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
        pr_err("patch syscall %d failed\n", nr);
        return -EIO;
    }

    return 0;
}

// Direct syscall table patching: overwrite syscall_table[nr] with fn,
// save original to *old, and record for restoration at module exit.
void ksu_syscall_table_hook(int nr, syscall_fn_t fn, syscall_fn_t *old)
{
    if (ksu_syscall_table == NULL)
        return;
    if (nr < 0 || nr >= __NR_syscalls) {
        pr_info("invalid nr: %d\n", nr);
        return;
    }

    mutex_lock(&hooked_entries_lock);

    syscall_fn_t orig = READ_ONCE(ksu_syscall_table[nr]);
    if (old)
        *old = orig;

    // Record for later restoration
    int i;
    bool found = false;
    for (i = 0; i < hooked_count; i++) {
        if (hooked_entries[i].nr == nr) {
            found = true;
            break;
        }
    }
    if (!found) {
        if (hooked_count < ARRAY_SIZE(hooked_entries)) {
            hooked_entries[hooked_count].nr = nr;
            hooked_entries[hooked_count].orig = orig;
            hooked_count++;
        } else {
            pr_warn("hooked_entries full, cannot track syscall %d for restoration\n", nr);
        }
    }

    patch_syscall_table(nr, fn);

    mutex_unlock(&hooked_entries_lock);
}

// Restore syscall_table[nr] to its original value and remove from tracking list.
void ksu_syscall_table_unhook(int nr)
{
    int i;

    if (ksu_syscall_table == NULL)
        return;
    if (nr < 0 || nr >= __NR_syscalls)
        return;

    mutex_lock(&hooked_entries_lock);

    for (i = 0; i < hooked_count; i++) {
        if (hooked_entries[i].nr == nr) {
            patch_syscall_table(nr, hooked_entries[i].orig);
            // Remove entry by swapping with last
            hooked_entries[i] = hooked_entries[--hooked_count];
            mutex_unlock(&hooked_entries_lock);
            pr_info("unhooked syscall %d\n", nr);
            return;
        }
    }

    mutex_unlock(&hooked_entries_lock);
    pr_warn("syscall %d not found in hooked entries\n", nr);
}

static int __init ksu_find_ni_syscall_slots(int *out_slots, int max_slots)
{
    unsigned long ni_syscall;
    int i, count = 0;

    if (!ksu_syscall_table || max_slots <= 0)
        return 0;

    ni_syscall = (unsigned long)ksu_resolve_symbol_for_functable_hook("__arm64_sys_ni_syscall");

    pr_info("sys_ni_syscall: 0x%lx\n", ni_syscall);

    if (!ni_syscall)
        return 0;

    for (i = 0; i < __NR_syscalls && count < max_slots; i++) {
        if ((unsigned long)ksu_syscall_table[i] == ni_syscall) {
            out_slots[count++] = i;
            pr_info("ni_syscall %d: %d\n", count, i);
        }
    }

    return count;
}

// Unified dispatcher: reads original NR from x8, dispatches to handler.
// Validates that syscallno matches our dispatcher slot (i.e. we redirected it),
// otherwise it's a spurious call — return -ENOSYS.
static long __nocfi ksu_syscall_dispatcher(const struct pt_regs *regs)
{
    if (regs->syscallno != ksu_dispatcher_nr)
        return -ENOSYS;

    int orig_nr = (int)PT_REGS_ORIG_SYSCALL(regs);

    if (regs->syscallno == orig_nr)
        return -ENOSYS;

    // Restore registers to original state before dispatching
    ((struct pt_regs *)regs)->syscallno = orig_nr;
    PT_REGS_ORIG_SYSCALL((struct pt_regs *)regs) = orig_nr;

    if (likely(orig_nr >= 0 && orig_nr < __NR_syscalls)) {
        ksu_syscall_hook_fn fn = READ_ONCE(syscall_hooks[orig_nr]);
        if (likely(fn))
            return fn(orig_nr, regs);
    }

    return -ENOSYS;
}

// Register a handler into the dispatcher's routing table.
// Does not modify the syscall table — the dispatcher slot is shared by all hooks.
int ksu_register_syscall_hook(int nr, ksu_syscall_hook_fn fn)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;
    if (READ_ONCE(syscall_hooks[nr])) {
        pr_warn("syscall hook for nr=%d already registered, skip\n", nr);
        return -EEXIST;
    }
    WRITE_ONCE(syscall_hooks[nr], fn);
    pr_info("registered syscall hook for nr=%d\n", nr);
    return 0;
}

// Remove a handler from the dispatcher's routing table.
// The syscall table is not touched — only the dispatcher stops routing this nr.
void ksu_unregister_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return;
    WRITE_ONCE(syscall_hooks[nr], NULL);
    pr_info("unregistered syscall hook for nr=%d\n", nr);
}

bool ksu_has_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return false;
    return READ_ONCE(syscall_hooks[nr]) != NULL;
}

/* y7s-adapt P47: task_pt_regs(current) lives in <asm/processor.h>. */
#include <asm/processor.h>
/* ---- y7s-adapt P41: five-slot direct table backend ---- */
static syscall_fn_t ksu_orig_saved[__NR_syscalls];
static bool ksu_orig_saved_done;

/* y7s-adapt P46: real functions behind the vendor thunks. */
static syscall_fn_t ksu_real_setresuid, ksu_real_execve, ksu_real_execveat;

long ksu_call_saved_syscall(int nr, const struct pt_regs *regs)
{
    long (*fn8)(unsigned long, unsigned long, unsigned long, unsigned long,
                unsigned long, unsigned long, unsigned long, unsigned long);
    syscall_fn_t fn;
    if (!ksu_orig_saved_done || !regs)
        return -ENOSYS;
    switch (nr) {
    case __NR_setresuid: fn = ksu_real_setresuid; break;
    case __NR_execve: fn = ksu_real_execve; break;
    case __NR_execveat: fn = ksu_real_execveat; break;
    default:
        if (nr < 0 || nr >= __NR_syscalls)
            return -ENOSYS;
        fn = ksu_orig_saved[nr];
        break;
    }
    if (!fn)
        return -ENOSYS;
    fn8 = (void *)fn;
    return fn8(regs->regs[0], regs->regs[1], regs->regs[2], regs->regs[3],
               regs->regs[4], regs->regs[5], regs->regs[6], regs->regs[7]);
}

extern long ksu_hook_setresuid(int orig_nr, const struct pt_regs *regs);
extern long ksu_hook_execve(int orig_nr, const struct pt_regs *regs);
extern long ksu_hook_execveat(int orig_nr, const struct pt_regs *regs);
extern long ksu_hook_newfstatat(int orig_nr, const struct pt_regs *regs);
extern long ksu_hook_faccessat(int orig_nr, const struct pt_regs *regs);

/* y7s-adapt P50: [current+0x28] is NOT the stack on the vendor
 * task_struct (donor headers lie) - recover the frame from sp,
 * exactly like the vendor thunk loads args: ldp x0,x1,[sp]. */
static int ksu_fwd_probe_seen[5];
/* y7s-adapt P83: reboot-install supercall (manager/ksud driver-fd entry).
 * Magic pair 0xDEADBEEF/0xCAFEBABE -> install the [ksu_driver] anon fd
 * and write the number back to arg4; anything else forwards to the
 * koreloc-resolved sys_reboot (the table slot may hold a vendor thunk,
 * never call the saved word through fn8 — see P43). */
static int ksu_dbg_rb;
static int ksu_dbg_rbfwd;
module_param_named(dbg_rb, ksu_dbg_rb, int, 0644);
module_param_named(dbg_rbfwd, ksu_dbg_rbfwd, int, 0644);

static long ksu_hook_reboot(int orig_nr, const struct pt_regs *regs)
{
    unsigned long y7s_m1 = (unsigned long)PT_REGS_SYSCALL_PARM1(regs);
    unsigned long y7s_m2 = (unsigned long)PT_REGS_PARM2(regs);
    long (*y7s_reboot)(unsigned long, unsigned long, unsigned long, unsigned long);
    if (y7s_m1 == 0xDEADBEEFUL && y7s_m2 == 0xCAFEBABEUL) {
        int __user *y7s_outp = (int __user *)PT_REGS_SYSCALL_PARM4(regs);
        int y7s_fd = ksu_install_fd();
        if (y7s_fd < 0) {
            pr_err("y7s P83: ksu_install_fd failed: %d\n", y7s_fd);
            return -EINVAL;
        }
        if (copy_to_user(y7s_outp, &y7s_fd, sizeof(y7s_fd))) {
            pr_err("y7s P83: fd copy_to_user failed\n");
            ksu_close_fd(y7s_fd);
            return -EFAULT;
        }
        ksu_dbg_rb++;
        return 0;
    }
    y7s_reboot = (void *)ksu_koreloc_resolve("sys_reboot");
    if (y7s_reboot) {
        ksu_dbg_rbfwd++;
        return y7s_reboot(regs->regs[0], regs->regs[1], regs->regs[2], regs->regs[3]);
    }
    return ksu_call_saved_syscall(orig_nr, regs);
}

__attribute__((used)) static long __nocfi ksu_hook_entry_c(int idx, int nr, struct pt_regs *regs)
{
    if (idx >= 0 && idx < 5 && ksu_fwd_probe_seen[idx] < 3) {
        ksu_fwd_probe_seen[idx]++;
        pr_info("y7s P52: hook slot %d nr=%d call #%d regs=0x%lx\n",
            idx, nr, ksu_fwd_probe_seen[idx], (unsigned long)regs);
    }
    switch (idx) {
    case 0: return ksu_hook_setresuid(nr, regs);
    case 1: return ksu_hook_execve(nr, regs);
    case 2: return ksu_hook_execveat(nr, regs);
    case 3: return ksu_hook_newfstatat(nr, regs);
    case 4: return ksu_hook_faccessat(nr, regs);
    case 5: return ksu_hook_reboot(nr, regs);
    }
    return ksu_call_saved_syscall(nr, regs);
}
__attribute__((naked)) static void ksu_stub_setresuid(void)
{
    asm volatile("mov x2, sp\n\tmov x1, #147\n\tmov x0, #0\n\tb ksu_hook_entry_c");
}
__attribute__((naked)) static void ksu_stub_execve(void)
{
    asm volatile("mov x2, sp\n\tmov x1, #221\n\tmov x0, #1\n\tb ksu_hook_entry_c");
}
__attribute__((naked)) static void ksu_stub_execveat(void)
{
    asm volatile("mov x2, sp\n\tmov x1, #281\n\tmov x0, #2\n\tb ksu_hook_entry_c");
}
__attribute__((naked)) static void ksu_stub_newfstatat(void)
{
    asm volatile("mov x2, sp\n\tmov x1, #79\n\tmov x0, #3\n\tb ksu_hook_entry_c");
}
__attribute__((naked)) static void ksu_stub_faccessat(void)
{
    asm volatile("mov x2, sp\n\tmov x1, #48\n\tmov x0, #4\n\tb ksu_hook_entry_c");
}

/* y7s-adapt P83: slot 142 (reboot) stub. */
__attribute__((naked)) static void ksu_stub_reboot(void)
{
    asm volatile("mov x2, sp\n\tmov x1, #142\n\tmov x0, #5\n\tb ksu_hook_entry_c");
}

void __init ksu_syscall_hook_init(void)
{
    int ni_slot;

    memset(syscall_hooks, 0, sizeof(syscall_hooks));

    ksu_syscall_table = (syscall_fn_t *)ksu_resolve_symbol_for_functable_hook("sys_call_table");
    pr_info("sys_call_table=0x%lx", (unsigned long)ksu_syscall_table);

    if (!ksu_syscall_table)
        return;

    // Find one ni_syscall slot for the dispatcher
    if (ksu_find_ni_syscall_slots(&ni_slot, 1) < 1) {
        pr_err("failed to find ni_syscall slot for dispatcher\n");
        return;
    }

    ksu_dispatcher_nr = ni_slot;
    ksu_syscall_table_hook(ksu_dispatcher_nr, (syscall_fn_t)ksu_syscall_dispatcher, NULL);
    pr_info("dispatcher installed at slot %d\n", ksu_dispatcher_nr);

    /* y7s-adapt P41: save originals, then write the five stubs. */
    {
        static const int stub_nrs[6] = { __NR_setresuid, __NR_execve, __NR_execveat,
                                      __NR_newfstatat, __NR_faccessat, __NR_reboot };
        static void (*const stub_fns[6])(void) = {
            ksu_stub_setresuid, ksu_stub_execve, ksu_stub_execveat,
            ksu_stub_newfstatat, ksu_stub_faccessat, ksu_stub_reboot };
        int i;
        for (i = 0; i < 6; i++)
            ksu_orig_saved[stub_nrs[i]] = ksu_syscall_table[stub_nrs[i]];
        ksu_orig_saved_done = true;
        /* y7s-adapt P46: resolve the real functions behind the
         * vendor thunks BEFORE any stub is written. */
        {
            unsigned long t147 = (unsigned long)ksu_orig_saved[__NR_setresuid];
            unsigned int tw = *(volatile unsigned int *)t147;
            pr_info("y7s P46: slot147 saved=0x%lx word=0x%08x\n",
                t147, tw);
            if (tw == 0xd2800154u) {
                unsigned long *vend = (unsigned long *)(t147 - 0x11c);
                ksu_real_setresuid = (syscall_fn_t)vend[10];
                ksu_real_execve = (syscall_fn_t)vend[2];
                ksu_real_execveat = (syscall_fn_t)vend[3];
                pr_info("y7s P46: vend=0x%lx setresuid=0x%lx execve=0x%lx execveat=0x%lx\n",
                    (unsigned long)vend, (unsigned long)ksu_real_setresuid,
                    (unsigned long)ksu_real_execve, (unsigned long)ksu_real_execveat);
            } else {
                pr_info("y7s P46: slot147 not a thunk, direct forward\n");
                ksu_real_setresuid = ksu_orig_saved[__NR_setresuid];
                ksu_real_execve = ksu_orig_saved[__NR_execve];
                ksu_real_execveat = ksu_orig_saved[__NR_execveat];
            }
        }
        for (i = 0; i < 6; i++) {
            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);
            pr_info("y7s P52: slot %d -> stub %pS readback=0x%lx\n",
                stub_nrs[i], stub_fns[i],
                (unsigned long)READ_ONCE(ksu_syscall_table[stub_nrs[i]]));
        }
    }
}

void __exit ksu_syscall_hook_exit(void)
{
    int i;

    if (!ksu_syscall_table)
        goto clear_state;

    // First, restore all patched syscall table entries while the dispatcher
    // and hook table are still intact, so in-flight syscalls see valid state.
    mutex_lock(&hooked_entries_lock);
    for (i = 0; i < hooked_count; i++) {
        int nr = hooked_entries[i].nr;
        syscall_fn_t orig = hooked_entries[i].orig;

        pr_info("restore syscall %d to 0x%lx\n", nr, (unsigned long)orig);
        if (ksu_patch_text(&ksu_syscall_table[nr], &orig, sizeof(orig), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
            pr_err("restore syscall %d failed\n", nr);
        }
    }
    hooked_count = 0;
    mutex_unlock(&hooked_entries_lock);

clear_state:
    // Now that the syscall table is restored, clear internal state.
    // At this point the tracepoint is already unregistered and synchronized
    // (done by ksu_syscall_hook_manager_exit before calling us), so no new
    // dispatches will occur.
    memset(syscall_hooks, 0, sizeof(syscall_hooks));
    ksu_dispatcher_nr = -1;

    pr_info("all syscall hooks restored\n");
}

#endif /* __aarch64__ */
