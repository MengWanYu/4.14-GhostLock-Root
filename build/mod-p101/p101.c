/* y7s-adapt P101: (re)create the zygisk `disable` flags from kernel space.
 *
 * The rootd daemon cannot create files under /data/adb/modules/<id>/ (writehex
 * gets EACCES there), but kernel-space vfs calls made in the daemon's own
 * context (u:r:init:s0) do work -- p96 proved it for unlink().  This restores
 * the safe baseline so opening the KernelSU manager cannot trigger a zygisk
 * module load before our safety valves are in place.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/string.h>

static int y7s_p101_rc = -1;
module_param_named(rc, y7s_p101_rc, int, 0444);

static const char * const y7s_paths[] = {
	"/data/adb/modules/zygisksu/disable",
	"/data/adb/modules/zygisk_lsposed/disable",
};

static int __init y7s_p101_init(void)
{
	struct file *fp;
	int i, bad = 0;

	for (i = 0; i < ARRAY_SIZE(y7s_paths); i++) {
		fp = filp_open(y7s_paths[i], O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (IS_ERR(fp)) {
			pr_err("y7s P101: open %s failed: %ld\n", y7s_paths[i], PTR_ERR(fp));
			bad |= (1 << i);
			continue;
		}
		filp_close(fp, NULL);
		pr_info("y7s P101: created %s\n", y7s_paths[i]);
	}
	y7s_p101_rc = bad;
	pr_info("y7s P101: done bad=%d\n", bad);
	return 0;
}

static void __exit y7s_p101_exit(void)
{
}

module_init(y7s_p101_init);
module_exit(y7s_p101_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P101 re-create zygisk disable flags");
