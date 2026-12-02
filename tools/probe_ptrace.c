/* y7s-adapt P114: is ptrace(zygote) actually allowed for us?
 *
 * ZygiskNext injects into zygote via ptrace.  Something is stopping that from
 * working.  Rather than relying on a userspace probe (which needs root-exec we
 * keep losing), ask the kernel directly: call ptrace_may_access() with the
 * zygote task while running in the rootd daemon's context (u:r:init:s0, uid 0 --
 * the very context a Zygisk-style injector would use).
 *
 * ptrace_may_access is NOT exported; it is pinned to its device address with
 * tools/patch_sym.py (same SHN_ABS trick und_abs.py uses).
 *
 * Result goes to /data/adb/ptrace_result.txt (writable even under Enforcing).
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/cred.h>

extern int ptrace_may_access(struct task_struct *task, unsigned int mode);

#ifndef PTRACE_MODE_ATTACH
#define PTRACE_MODE_ATTACH 0x02
#endif

static int y7s_p114_rc = -1;
module_param_named(rc, y7s_p114_rc, int, 0444);

static char out[512];
static int outlen;

static void lg(const char *fmt, ...)
{
	va_list ap;
	int n;
	if (outlen > (int)sizeof(out) - 96)
		return;
	va_start(ap, fmt);
	n = vsnprintf(out + outlen, sizeof(out) - outlen, fmt, ap);
	va_end(ap);
	if (n > 0)
		outlen += n;
}

static void flush(void)
{
	struct file *fp;
	loff_t pos = 0;
	fp = filp_open("/data/adb/ptrace_result.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(fp))
		return;
	kernel_write(fp, out, outlen, &pos);
	filp_close(fp, NULL);
}

static struct task_struct *by_comm(const char *want)
{
	struct task_struct *p, *found = NULL;
	rcu_read_lock();
	for_each_process(p) {
		if (p->comm && strncmp(p->comm, want, strlen(want)) == 0) {
			found = p;
			get_task_struct(found);
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

static int __init y7s_p114_init(void)
{
	struct task_struct *t;
	struct task_struct *me = current;
	int rc;

	lg("=== ptrace probe (kernel) ===\n");
	lg("self comm=%s pid=%d uid=%d\n", me->comm, me->pid,
	   from_kuid(&init_user_ns, current_uid()));

	t = by_comm("zygote64");
	if (!t)
		t = by_comm("zygote");
	if (!t) {
		lg("zygote task NOT FOUND\n");
		flush();
		return 0;
	}
	lg("target comm=%s pid=%d\n", t->comm, t->pid);

	rc = ptrace_may_access(t, PTRACE_MODE_ATTACH);
	lg("ptrace_may_access(ATTACH) = %d %s\n", rc, rc == 0 ? "(ALLOWED)" : "(DENIED)");

	rc = ptrace_may_access(t, PTRACE_MODE_ATTACH | 0x08 /* FSCREDS */);
	lg("ptrace_may_access(ATTACH|FSCREDS) = %d %s\n", rc, rc == 0 ? "(ALLOWED)" : "(DENIED)");

	put_task_struct(t);
	lg("=== done ===\n");
	y7s_p114_rc = 0;
	flush();
	return 0;
}

static void __exit y7s_p114_exit(void)
{
}

module_init(y7s_p114_init);
module_exit(y7s_p114_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P114 ptrace-may-access probe for zygote");
