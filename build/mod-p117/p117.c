/* y7s-adapt P117: real_cred := cred, bare assignment (no refcount games).
 *
 * P115 proved ptrace_may_access(zygote, ATTACH|REALCREDS) is DENIED while plain
 * ATTACH is ALLOWED, and /proc/<pid>/status shows Uid=2000 for the crown'd
 * daemon even though getuid() returns 0 -- the crown only swapped `cred`.
 * ZygiskNext ptraces with PTRACE_MODE_ATTACH_REALCREDS, so it was always denied.
 *
 * P116 (get_cred + rcu_assign_pointer + put_cred) and its put_cred-less variant
 * both destabilised the box, so this one is the dumbest possible thing: assign
 * the pointer.  The daemon holds `cred` for its entire life, so the extra
 * reference real_cred now points at is not going away.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/uaccess.h>

static int y7s_p117_rc = -1;
module_param_named(rc, y7s_p117_rc, int, 0444);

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

	fp = filp_open("/data/adb/realcred2.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(fp))
		return;
	kernel_write(fp, out, outlen, &pos);
	filp_close(fp, NULL);
}

static int __init y7s_p117_init(void)
{
	const struct cred *c = current->cred;
	const struct cred *old = current->real_cred;

	lg("=== real_cred bare fixer ===\n");
	lg("comm=%s pid=%d\n", current->comm, current->pid);
	lg("before: cred.uid=%d real_cred.uid=%d\n",
	   from_kuid(&init_user_ns, c->uid),
	   from_kuid(&init_user_ns, old->uid));

	if (c != old) {
		current->real_cred = c;
		lg("assigned real_cred := cred\n");
	} else {
		lg("already identical\n");
	}

	lg("after:  cred.uid=%d real_cred.uid=%d\n",
	   from_kuid(&init_user_ns, current->cred->uid),
	   from_kuid(&init_user_ns, current->real_cred->uid));
	lg("=== end ===\n");
	y7s_p117_rc = 0;
	flush();
	return 0;
}

static void __exit y7s_p117_exit(void)
{
}

module_init(y7s_p117_init);
module_exit(y7s_p117_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P117 real_cred := cred (bare)");
