/* y7s-adapt P115: which ptrace modes are denied for zygote from our root ctx? */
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

static int y7s_p115_rc = -1;
module_param_named(rc, y7s_p115_rc, int, 0444);

static char out[1024];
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

	fp = filp_open("/data/adb/ptrace_result2.txt",
		       O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(fp))
		return;
	kernel_write(fp, out, outlen, &pos);
	filp_close(fp, NULL);
}

static void probe(struct task_struct *t, unsigned int mode, const char *label)
{
	int rc = ptrace_may_access(t, mode);

	lg("%s = %d (%s)\n", label, rc, rc == 0 ? "ALLOWED" : "DENIED");
}

static int __init y7s_p115_init(void)
{
	struct task_struct *t;
	struct pid *pid;

	lg("=== ptrace mode matrix (root ctx) ===\n");

	pid = find_get_pid(ZYGOTE_PID);
	if (!pid) {
		lg("find_get_pid(%d) failed\n", ZYGOTE_PID);
		flush();
		return 0;
	}
	t = get_pid_task(pid, PIDTYPE_PID);
	put_pid(pid);
	if (!t) {
		lg("task %d not found\n", ZYGOTE_PID);
		flush();
		return 0;
	}
	lg("target pid=%d comm=%s\n", t->pid, t->comm);

	probe(t, 0x01, "0x01 READ");
	probe(t, 0x02, "0x02 ATTACH");
	probe(t, 0x0a, "0x0a ATTACH|FSCREDS");
	probe(t, 0x12, "0x12 ATTACH|REALCREDS");
	probe(t, 0x11, "0x11 READ|REALCREDS");

	put_task_struct(t);
	lg("=== done ===\n");
	y7s_p115_rc = 0;
	flush();
	return 0;
}

static void __exit y7s_p115_exit(void)
{
}

module_init(y7s_p115_init);
module_exit(y7s_p115_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P115 ptrace mode matrix for zygote");
