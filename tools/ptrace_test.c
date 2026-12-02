/* raw-syscall ptrace probe: no libc, no TLS, runs on Android 11 */
#define __NR_ptrace 117
#define __NR_write  64
#define __NR_exit   93
#define PTRACE_ATTACH 16
#define PTRACE_DETACH 17

static long raw4(long n, long a, long b, long c, long d)
{
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc #0" : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
    return x0;
}

static void pnum(long v)
{
    char b[24];
    int i = 23;
    b[i] = 0;
    if (v < 0) { b[--i] = '-'; v = -v; }
    if (v == 0) b[--i] = '0';
    while (v > 0) { b[--i] = '0' + (v % 10); v /= 10; }
    raw4(__NR_write, 2, (long)(b + i), 23 - i, 0);
}

static void pstr(const char *s)
{
    int n = 0;
    while (s[n]) n++;
    raw4(__NR_write, 2, (long)s, n, 0);
}

/* argv[1] = pid as decimal */
void cmain(long *sp)
{
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    long pid = 0;
    pstr("=== ptrace probe ===\n");
    if (argc < 2) { pstr("no pid\n"); raw4(__NR_exit, 2, 0, 0, 0); }
    for (char *p = argv[1]; *p; p++) pid = pid * 10 + (*p - '0');
    pstr("pid="); pnum(pid); pstr("\n");
    long r = raw4(__NR_ptrace, PTRACE_ATTACH, pid, 0, 0);
    pstr("ATTACH rc="); pnum(r); pstr("\n");
    if (r == 0) {
        long r2 = raw4(__NR_ptrace, PTRACE_DETACH, pid, 0, 0);
        pstr("DETACH rc="); pnum(r2); pstr("\n");
    }
    pstr("=== done ===\n");
    raw4(__NR_exit, 0, 0, 0, 0);
}

__asm__(".globl _start\n_start:\n mov x0, sp\n bl cmain\n");
