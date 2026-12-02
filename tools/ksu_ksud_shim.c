/* ksu_ksud_shim.c — minimal KSUD_PATH stand-in for the su->ksud redirect.
 *
 * Context: kernelsu (this build) intercepts execve("/system/bin/su") from an
 * allowlisted uid, applies the root profile via escape_with_root_profile(),
 * then re-execs KSUD_PATH (/data/adb/ksud) with the caller's argv. The real
 * ksud is a full daemon; for the unattended su acceptance we only need the
 * su-style CLI behaviour:
 *     su -c CMD   ->  sh -c CMD
 *     su CMD      ->  sh -c CMD
 *     su          ->  sh (interactive, reads stdin)
 *
 * Built nostdlib/-static: raw aarch64 syscalls only, no libc, ~2 KB, so it
 * fits the rootd property-channel writehex (880 B chunks).
 *
 * Build:
 *   clang --target=aarch64-linux-android21 -nostdlib -static -O2 \
 *       -Wl,-e,_start -o ksu_ksud_shim ksu_ksud_shim.c
 */
#define __NR_execve 221
#define __NR_exit 93

static long raw_syscall3(long n, long a, long b, long c)
{
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}

static int eq(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

__attribute__((used, noinline)) void cmain(unsigned long *sp)
{
    unsigned long argc = sp[0];
    char **argv = (char **)&sp[1];
    char **envp = (char **)&sp[argc + 2];
    static char *nargv[6];
    static char sh_path[] = "/system/bin/sh";
    static char dash_c[] = "-c";
    static char sh_name[] = "sh";

    /* y7s-adapt: the manager's reboot("soft_reboot") calls
     * `/data/adb/ksud soft-reboot` through the root shell. The real ksud
     * implements a userspace reboot; our shim used to fall through to
     * `sh -c soft-reboot` (command not found - the button silently did
     * nothing). Map it to the classic Android soft restart. */
    /* Android 11 toolbox stop/start take a SERVICE argument - the classic
     * "stop; start" no-arg form is a silent no-op here (verified: the button
     * did nothing). Do what the real ksud does: kill every userspace process
     * except init(1)/kthreadd(2)/ourselves; init then respawns zygote and
     * surfaceflinger, which replays the boot animation. Kernel threads
     * ignore SIGKILL, so no pid check on comm is needed. */
    static char soft_cmd[] =
        "echo soft-reboot @$(date) >> /data/local/tmp/ksud_calls.log; "
        "for d in /proc/[0-9]*; do p=${d#/proc/}; "
        "[ \"$p\" = 1 ] && continue; [ \"$p\" = 2 ] && continue; "
        "[ \"$p\" = \"$$\" ] && continue; "
        "kill -9 $p 2>/dev/null; done";
    nargv[0] = sh_name;
    if (argc >= 2 && argv[1] && eq(argv[1], "soft-reboot")) {
        nargv[1] = dash_c;
        nargv[2] = soft_cmd;
        nargv[3] = 0;
    } else if (argc >= 3 && argv[1] && argv[1][0] == '-' && argv[1][1] == 'c' && argv[1][2] == '\0') {
        nargv[1] = dash_c;
        nargv[2] = argv[2];
        nargv[3] = 0;
    } else if (argc >= 2 && argv[1] && argv[1][0] != '-') {
        nargv[1] = dash_c;
        nargv[2] = argv[1];
        nargv[3] = 0;
    } else {
        nargv[1] = 0;
    }

    raw_syscall3(__NR_execve, (long)sh_path, (long)nargv, (long)envp);
    /* execve failed (e.g. sh missing): exit 127 */
    raw_syscall3(__NR_exit, 127, 0, 0);
}

__attribute__((naked)) void _start(void)
{
    __asm__ volatile(
        "mov x0, sp\n"
        "bl cmain\n"
        "mov w8, #93\n"
        "svc #0\n"
        "1: b 1b\n");
}
