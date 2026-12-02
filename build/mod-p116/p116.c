/* y7s-adapt P116: fix the incomplete crown -- set real_cred := cred.
 *
 * P115 proved the split: ptrace_may_access() returns ALLOWED for plain
 * MODE_ATTACH but DENIED for ATTACH|REALCREDS / ATTACH|FSCREDS, because
 * /proc/<pid>/status showed Uid=2000 (status reads real_cred) even though
 * getuid() said 0 (that reads cred).
 *
 * ZygiskNext ptraces zygote with PTRACE_MODE_ATTACH_REALCREDS, so it was always
 * denied.  This module runs in the crown'd daemon's own context, so `current`
 * IS the daemon -- one assignment fixes it.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/uaccess.h>

static int y7s_p116_rc = -1;
module_param_named(rc, y7s_p116_rc, int, 0444);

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

	fp = filp_open("/data/adb/realcred.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(fp))
		return;
	kernel_write(fp, out, outlen, &pos);
	filp_close(fp, NULL);
}

static int __init y7s_p116_init(void)
{
	const struct cred *c = current->cred;
	const struct cred *old = current->real_cred;

	lg("=== real_cred fixer ===\n");
	lg("comm=%s pid=%d\n", current->comm, current->pid);
	lg("before: cred uid=%d real_cred uid=%d\n",
	   from_kuid(&init_user_ns, c->uid),
	   from_kuid(&init_user_ns, old->uid));

	if (c != old) {
		get_cred(c);
		rcu_assign_pointer(current->real_cred, c);
		lg("real_cred := cred  (done)\n");
	} else {
		lg("already identical, nothing to do\n");
	}

	lg("after:  cred uid=%d real_cred uid=%d\n",
	   from_kuid(&init_user_ns, current->cred->uid),
	   from_kuid(&init_user_ns, current->real_cred->uid));
	lg("=== end ===\n");
	y7s_p116_rc = 0;
	flush();
	return 0;
}

static void __exit y7s_p116_exit(void)
{
}

module_init(y7s_p116_init);
module_exit(y7s_p116_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P116 real_cred := cred");
