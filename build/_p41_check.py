def do_p41_direct_table_backend(root):
    """P41: this kernel has no CONFIG_FTRACE_SYSCALLS, so the sys_enter
    tracepoint redirect never fires and the five registered hooks
    (setresuid 147 / execve 221 / execveat 281 / newfstatat 79 /
    faccessat 48 - all per this kernel asm-generic unistd.h) are dead.
    Direct table backend: write five thin stubs into the slots; the stubs
    forward to the hook functions; the hooks call the ORIGINALS from a
    saved copy (calling the live table would recurse stub->hook->stub)."""
    J = chr(10)
    ok = patch_file(
        root, 'hook/syscall_hook.h',
        J.join(['extern syscall_fn_t *ksu_syscall_table;']),
        J.join(['extern syscall_fn_t *ksu_syscall_table;',
                 '',
                 '/* y7s-adapt P41: call a SAVED original (pre-patch) syscall */',
                 'long ksu_call_saved_syscall(int nr, const struct pt_regs *regs);']),
        'P41h saved-syscall extern')
    ok2 = patch_file(
        root, 'hook/syscall_event_bridge.c',
        'ksu_syscall_table[orig_nr](regs)',
        'ksu_call_saved_syscall(orig_nr, regs)',
        'P41b bridge calls saved originals',
        count=4)
    ok3 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['',
                 'void __init ksu_syscall_hook_init(void)',
                 '{',
                 '    int ni_slot;']),
        J.join(['',
                 '/* ---- y7s-adapt P41: five-slot direct table backend ---- */',
                 'static syscall_fn_t ksu_orig_saved[__NR_syscalls];',
                 'static bool ksu_orig_saved_done;',
                 '',
                 'long ksu_call_saved_syscall(int nr, const struct pt_regs *regs)',
                 '{',
                 '    syscall_fn_t fn;',
                 '    if (nr < 0 || nr >= __NR_syscalls || !ksu_orig_saved_done)',
                 '        return -ENOSYS;',
                 '    fn = ksu_orig_saved[nr];',
                 '    if (!fn)',
                 '        return -ENOSYS;',
                 '    return fn(regs);',
                 '}',
                 '',
                 'extern long ksu_hook_setresuid(int orig_nr, const struct pt_regs *regs);',
                 'extern long ksu_hook_execve(int orig_nr, const struct pt_regs *regs);',
                 'extern long ksu_hook_execveat(int orig_nr, const struct pt_regs *regs);',
                 'extern long ksu_hook_newfstatat(int orig_nr, const struct pt_regs *regs);',
                 'extern long ksu_hook_faccessat(int orig_nr, const struct pt_regs *regs);',
                 '',
                 'static long __nocfi ksu_stub_setresuid(const struct pt_regs *regs)',
                 '    { return ksu_hook_setresuid(__NR_setresuid, regs); }',
                 'static long __nocfi ksu_stub_execve(const struct pt_regs *regs)',
                 '    { return ksu_hook_execve(__NR_execve, regs); }',
                 'static long __nocfi ksu_stub_execveat(const struct pt_regs *regs)',
                 '    { return ksu_hook_execveat(__NR_execveat, regs); }',
                 'static long __nocfi ksu_stub_newfstatat(const struct pt_regs *regs)',
                 '    { return ksu_hook_newfstatat(__NR_newfstatat, regs); }',
                 'static long __nocfi ksu_stub_faccessat(const struct pt_regs *regs)',
                 '    { return ksu_hook_faccessat(__NR_faccessat, regs); }',
                 '',
                 'void __init ksu_syscall_hook_init(void)',
                 '{',
                 '    int ni_slot;']),
        'P41a stubs+saved-orig infrastructure')
    ok4 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['    ksu_dispatcher_nr = ni_slot;',
                 '    ksu_syscall_table_hook(ksu_dispatcher_nr, (syscall_fn_t)ksu_syscall_dispatcher, NULL);',
                 '    pr_info("dispatcher installed at slot %d' + chr(92) + 'n", ksu_dispatcher_nr);',
                 '}']),
        J.join(['    ksu_dispatcher_nr = ni_slot;',
                 '    ksu_syscall_table_hook(ksu_dispatcher_nr, (syscall_fn_t)ksu_syscall_dispatcher, NULL);',
                 '    pr_info("dispatcher installed at slot %d' + chr(92) + 'n", ksu_dispatcher_nr);',
                 '',
                 '    /* y7s-adapt P41: save originals, then write the five stubs. */',
                 '    {',
                 '        static const int stub_nrs[5] = { __NR_setresuid, __NR_execve, __NR_execveat,',
                 '                                      __NR_newfstatat, __NR_faccessat };',
                 '        static syscall_fn_t (*const stub_fns[5])(const struct pt_regs *) = {',
                 '            ksu_stub_setresuid, ksu_stub_execve, ksu_stub_execveat,',
                 '            ksu_stub_newfstatat, ksu_stub_faccessat };',
                 '        int i;',
                 '        for (i = 0; i < 5; i++)',
                 '            ksu_orig_saved[stub_nrs[i]] = ksu_syscall_table[stub_nrs[i]];',
                 '        ksu_orig_saved_done = true;',
                 '        for (i = 0; i < 5; i++) {',
                 '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',
                 '            pr_info("y7s P41: slot %d -> stub %pS' + chr(92) + 'n", stub_nrs[i], stub_fns[i]);',
                 '        }',
                 '    }',
                 '}']),
        'P41c init five-slot patch loop')
    return ok and ok2 and ok3 and ok4


def main():
    pass
