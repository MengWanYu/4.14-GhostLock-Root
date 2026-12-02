/* y7s-adapt P98: root exec primitive, take 2.
 *
 * P97 used UMH_WAIT_PROC and always saw rc=256 (exit code 1) with no output and
 * no SELinux audit line -- i.e. either the exec never happened, or it happened
 * in the `kernel` domain where Android's dontaudit rules hide everything.
 *
 * P98 separates the two: it waits only for kernel_execve (UMH_WAIT_EXEC) and
 * exposes the raw return value, so
 *     rc == 0   -> exec worked, the process itself then failed under policy
 *     rc == -13 -> EACCES from SELinux on the binary
 *
 * A real envp is supplied because Android's mksh is unhappy with an empty one.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/kmod.h>

static char p98_cmd[1024];
static int p98_rc = -1;
static int p98_runs;

module_param_named(rc, p98_rc, int, 0444);
module_param_named(runs, p98_runs, int, 0444);

static const char * const y7s_env[] = {
	"HOME=/",
	"PATH=/sbin:/system/sbin:/system/bin:/system/xbin",
	"TERM=linux",
	NULL
};

static int y7s_p98_set(const char *val, const struct kernel_param *kp)
{
	char *argv[4];
	int rc;

	if (!val)
		return -EINVAL;
	strncpy(p98_cmd, val, sizeof(p98_cmd) - 1);
	p98_cmd[sizeof(p98_cmd) - 1] = '\0';

	argv[0] = "/system/bin/sh";
	argv[1] = "-c";
	argv[2] = p98_cmd;
	argv[3] = NULL;

	pr_info("y7s P98: exec [%s]\n", p98_cmd);
	rc = call_usermodehelper(argv[0], argv, (char **)y7s_env, UMH_WAIT_EXEC);
	p98_rc = rc;
	p98_runs++;
	pr_info("y7s P98: exec rc=%d runs=%d\n", rc, p98_runs);
	return 0;
}

static int y7s_p98_get(char *buffer, const struct kernel_param *kp)
{
	return scnprintf(buffer, PAGE_SIZE, "%s", p98_cmd);
}

static const struct kernel_param_ops y7s_p98_ops = {
	.set = y7s_p98_set,
	.get = y7s_p98_get,
};

module_param_cb(cmd, &y7s_p98_ops, NULL, 0644);

static int __init y7s_p98_init(void)
{
	p98_cmd[0] = '\0';
	pr_info("y7s P98: ready\n");
	return 0;
}

static void __exit y7s_p98_exit(void)
{
}

module_init(y7s_p98_init);
module_exit(y7s_p98_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P98 root exec primitive (wait-exec)");
