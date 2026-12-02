/* y7s-adapt P114: is ptrace(zygote) actually allowed in our root context?
 *
 * ZygiskNext injects into zygote via ptrace.  Something blocks that.  Instead of
 * relying on a userspace probe (root-exec keeps getting lost), ask the kernel:
 * call ptrace_may_access() on the zygote task while running inside the rootd
 * daemon (u:r:init:s0, uid 0) -- exactly the context an injector would use.
 *
 * ptrace_may_access is not exported -> pinned to its device address with
 * tools/patch_sym.py.  Built with -fno-stack-protector so __stack_chk_guard is
 * not referenced either.  Task lookup uses only exported helpers.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/cred.h>
#include <linux/string.h>
#include <linux/version.h>

#ifndef ZYGOTE_PID
#define ZYGOTE_PID 492
#endif

extern int ptrace_may_access(struct task_struct *task, unsigned int mode);

#ifndef PTRACE_MODE_ATTACH
#define PTRACE_MODE_ATTACH 0x02
#endif
#ifndef PTRACE_MODE_FSCREDS
#define PTRACE_MODE_FSCREDS 0x08
#endif

static int y7s_p114_rc = -1;
module_param_named(rc, y7s_p114_rc, int, 0444);

static char out[768];
static int outlen;

static void lg(const char *fmt, ...)
{
	va_list ap;
	int n;

	if (outlen > (int)sizeof(out) - 128)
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

	fp = filp_open("/data/adb/ptrace_result.txt",
		       O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(fp))
		return;
	kernel_write(fp, out, outlen, &pos);
	filp_close(fp, NULL);
}

static int __init y7s_p114_init(void)
{
	struct task_struct *t;
	struct pid *pid;
	int rc;

	lg("=== ptrace probe (kernel, root ctx) ===\n");
	lg("self comm=%s pid=%d\n", current->comm, current->pid);

	pid = find_get_pid(ZYGOTE_PID);
	if (!pid) {
		lg("find_get_pid(%d) failed\n", ZYGOTE_PID);
		flush();
		return 0;
	}
	t = get_pid_task(pid, PIDTYPE_PID);
	put_pid(pid);
	if (!t) {
		lg("zygote task %d not found\n", ZYGOTE_PID);
		flush();
		return 0;
	}
	lg("target comm=%s pid=%d\n", t->comm, t->pid);

	rc = ptrace_may_access(t, PTRACE_MODE_ATTACH);
	lg("may_access(ATTACH)            = %d %s\n", rc, rc == 0 ? "ALLOWED" : "DENIED");

	rc = ptrace_may_access(t, PTRACE_MODE_ATTACH | PTRACE_MODE_FSCREDS);
	lg("may_access(ATTACH|FSCREDS)    = %d %s\n", rc, rc == 0 ? "ALLOWED" : "DENIED");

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
