/* t00l.c (was su.c) — PD2166-form su: suid-root binary, stays u:r:shell:s0
 * (no domain transition), global-permissive does the SELinux work.
 * Modes:
 *   t00l            interactive: full uid switch + exec shell
 *   t00l -c CMD     run CMD via /system/bin/sh -c
 *   t00l -w         self-report (pid/uid/caps) then wait for external
 *                   in-kernel cred fix (marker /data/local/tmp/t00l.go),
 *                   then complete the uid switch + report again + shell.
 * Cap semantics: suid-root exec gives euid=0 but CapPrm clip to the
 * caller's bounding set (adbd 0xc0) AND vivo's adbd children carry
 * SECBIT_NOROOT, so even the uid-0 legacy special-case that would grant
 * 0xc0 permitted is OFF. complete_root() is therefore FAULT-TOLERANT:
 * setgroups/setresgid may EPERM (they need CAP_SETGID; gid stays 2000 —
 * cosmetic), but setresuid(0,0,0) MUST succeed: with euid already 0 the
 * kernel's capability check passes on "new value == old euid" without
 * any cap. That lands ruid=suid=euid=0 = id prints uid=0(root) even
 * with zero caps. After that a second in-kernel pass (or the daemon's
 * own privesc for the same uid) can raise caps if ever needed. */
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>

static void report(const char *tag) {
  fprintf(stderr, "[%s] pid=%d uid=%d euid=%d gid=%d egid=%d\n", tag,
          getpid(), getuid(), geteuid(), getgid(), getegid());
  int f = open("/proc/self/status", O_RDONLY);
  if (f >= 0) {
    char b[2048]; ssize_t r = read(f, b, sizeof(b) - 1);
    close(f);
    if (r > 0) {
      b[r] = 0;
      for (char *l = strtok(b, "\n"); l; l = strtok(NULL, "\n"))
        if (!strncmp(l, "Cap", 3))
          fprintf(stderr, "[%s] %s\n", tag, l);
    }
  }
}

static int complete_root(void) {
  int bad = 0;
  if (setgroups(0, NULL)) { perror("setgroups(EPERM tolerated)"); bad = 1; }
  if (setresgid(0, 0, 0)) { perror("setresgid(EPERM tolerated)"); bad = 2; }
  if (setresuid(0, 0, 0)) {
    perror("setresuid"); return 9;        /* this one is fatal */
  }
  return bad;                             /* 0 = clean, 1/2 = gid-only miss */
}

int main(int argc, char **argv) {
  if (geteuid() != 0) {
    fprintf(stderr, "not suid-root (mount nosuid?)\n"); return 1;
  }
  report("entry");                        /* uid family + NOROOT probe */
  if (argc >= 2 && !strcmp(argv[1], "-w")) {
    report("pre");
    for (int i = 0; i < 600; i++) {      /* 300s max wait for external fix */
      int fd = open("/data/local/tmp/t00l.go", O_RDONLY);
      if (fd >= 0) { close(fd); break; }
      usleep(500000);
    }
    if (complete_root() == 9) { report("post-fail"); return 1; }
    report("post");
    char *sh[] = {"/system/bin/sh", NULL};
    execv("/system/bin/sh", sh);
    perror("execv"); return 127;
  }
  if (argc >= 3 && !strcmp(argv[1], "-c")) {
    if (complete_root() == 9) return 1;
    char *sh[] = {"/system/bin/sh", "-c", argv[2], NULL};
    execv("/system/bin/sh", sh);
    perror("execv"); return 127;
  }
  if (complete_root() == 9) return 1;
  char *sh[] = {"/system/bin/sh", NULL};
  execv("/system/bin/sh", sh);
  perror("execv"); return 127;
}
