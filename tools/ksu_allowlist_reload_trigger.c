/* ksu_allowlist_reload_trigger.c — fire the module's zygote-exec matcher
 * WITHOUT any pre-execute path check (a shell `exec` builtin stats the file
 * first and never reaches the kernel for a nonexistent path).
 *
 * ksu_handle_execveat_ksud() matches: path prefix "/system/bin/app_process"
 * (18 bytes) + argv[1] == "-Xzygote" -> on_post_fs_data() -> reloads
 * /data/adb/ksu/.allowlist. We pass a nonexistent suffix so the real exec
 * fails harmlessly with ENOENT after the hook has run.
 *
 * Build:
 *   clang --target=aarch64-linux-android21 -nostdlib -static -O2 \
 *       -Wl,-e,_start -o ksu_reload_trig ksu_allowlist_reload_trigger.c
 */
#define __NR_exit 93
#define __NR_execveat 281
#define AT_FDCWD (-100)

static long raw_syscall5(long n, long a, long b, long c, long d, long e)
{
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory", "cc");
    return x0;
}

__attribute__((used, noinline)) void cmain(void)
{
    static char path[] = "/system/bin/app_process_TRIGGER";
    static char a0[] = "app_process";
    static char a1[] = "-Xzygote";
    static char *argv[3];
    argv[0] = a0;
    argv[1] = a1;
    argv[2] = 0;
    /* execveat(AT_FDCWD, path, argv, NULL, 0) — expected to return ENOENT
     * after the hook fired the allowlist reload */
    raw_syscall5(__NR_execveat, AT_FDCWD, (long)path, (long)argv, 0, 0);
    raw_syscall5(__NR_exit, 0, 0, 0, 0, 0);
}

__attribute__((naked)) void _start(void)
{
    __asm__ volatile(
        "bl cmain\n"
        "mov w8, #93\n"
        "svc #0\n"
        "1: b 1b\n");
}
