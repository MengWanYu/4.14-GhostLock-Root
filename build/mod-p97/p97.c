/* y7s-adapt P97: root exec primitive.
 *
 * The rootd property-channel daemon only supports cat/ls/id/kill/chmod/insmod/
 * loopmount/writehex -- there is no way to run a shell command as root, which
 * blocks every remaining step (ksud post-fs-data / services, setenforce,
 * module bookkeeping).
 *
 * This module exposes /sys/module/p97/parameters/cmd.  Writing a command string
 * into it runs  /system/bin/sh -c "<string>"  through call_usermodehelper() in
 * kernel context (root, kernel creds).  Output should be redirected to a file
 * that the daemon can then `cat`.
 *
 *   writehex /sys/module/p97/parameters/cmd 0 <nchunks>
 *   (the daemon pushes the bytes from debug.y7sf.h## properties)
 *
 * rc is exposed for the last run.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/kmod.h>
#include <linux/delay.h>

static char p97_cmd[1024];
static int p97_rc = -1;
static int p97_runs;

module_param_named(rc, p97_rc, int, 0444);
module_param_named(runs, p97_runs, int, 0444);

static int y7s_p97_set(const char *val, const struct kernel_param *kp)
{
	char *argv[4];
	int rc;

	if (!val)
		return -EINVAL;
	strncpy(p97_cmd, val, sizeof(p97_cmd) - 1);
	p97_cmd[sizeof(p97_cmd) - 1] = '\0';

	argv[0] = "/system/bin/sh";
	argv[1] = "-c";
	argv[2] = p97_cmd;
	argv[3] = NULL;

	pr_info("y7s P97: run [%s]\n", p97_cmd);
	rc = call_usermodehelper(argv[0], argv, NULL, UMH_WAIT_PROC);
	p97_rc = rc;
	p97_runs++;
	pr_info("y7s P97: rc=%d runs=%d\n", rc, p97_runs);
	return 0;
}

static int y7s_p97_get(char *buffer, const struct kernel_param *kp)
{
	return scnprintf(buffer, PAGE_SIZE, "%s", p97_cmd);
}

static const struct kernel_param_ops y7s_p97_ops = {
	.set = y7s_p97_set,
	.get = y7s_p97_get,
};

module_param_cb(cmd, &y7s_p97_ops, NULL, 0644);

static int __init y7s_p97_init(void)
{
	p97_cmd[0] = '\0';
	pr_info("y7s P97: exec primitive ready\n");
	return 0;
}

static void __exit y7s_p97_exit(void)
{
}

module_init(y7s_p97_init);
module_exit(y7s_p97_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P97 root exec primitive");
