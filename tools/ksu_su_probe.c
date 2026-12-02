/* ksu_su_probe.c — combined su-path probe, no pre-exec checks.
 * 1) faccessat("/system/bin/su", F_OK): the sucompat faccessat hook should
 *    redirect this to /data/adb/ksud for an allowlisted uid -> rc 0.
 * 2) execve("/system/bin/su", ["su","-c","id"]): for an allowlisted uid the
 *    hook grants the root profile and re-execs /data/adb/ksud with the same
 *    argv; our ksud shim then execs sh -c id -> the probe process BECOMES a
 *    root shell printing uid=0. If the hook is absent/not allowlisted the
 *    execve returns ENOENT and we print the errno.
 * Output via write(2) to stdout with a tiny hex/dec printer, then exit(77).
 */
#define __NR_write 64
#define __NR_exit 93
#define __NR_execve 221
#define __NR_faccessat 48

static long raw(long n, long a, long b, long c, long d, long e)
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

static void w(const char *s, long n)
{
    raw(__NR_write, 1, (long)s, n, 0, 0);
}

static void wdec(long v)
{
    char b[24];
    int i = 23;
    int neg = v < 0;
    unsigned long u = neg ? -v : v;
    b[i--] = '\n';
    do { b[i--] = '0' + (u % 10); u /= 10; } while (u);
    if (neg) b[i--] = '-';
    w(&b[i + 1], 23 - i);
}

__attribute__((used, noinline)) void cmain(unsigned long *sp)
{
    unsigned long argc = sp[0];
    char **argv = (char **)&sp[1];
    char **envp = (char **)&sp[argc + 2];
    static char su_path[] = "/system/bin/su";
    static char c0[] = "su";
    static char c1[] = "-c";
    static char c2[] = "id";
    static char *su_argv[4];

    w("probe: faccessat rc=", 21);
    long rc = raw(__NR_faccessat, -100, (long)su_path, 0 /*F_OK*/, 0, 0);
    wdec(rc);
    w("probe: execve su...\n", 20);
    su_argv[0] = c0; su_argv[1] = c1; su_argv[2] = c2; su_argv[3] = 0;
    rc = raw(__NR_execve, (long)su_path, (long)su_argv, (long)envp, 0, 0);
    w("probe: execve returned rc=", 27);
    wdec(rc);
    raw(__NR_exit, 77, 0, 0, 0, 0);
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
