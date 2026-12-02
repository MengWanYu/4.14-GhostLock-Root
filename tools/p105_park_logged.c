/* y7s-adapt P105: enable zygisk modules by removing their `disable` flags.
 *
 * Rationale: P94/P95 concluded "vendor anti-tamper blocks zygisk" and parked
 * both modules behind a `disable` file.  P105 re-analysed the pstore and found
 * the real chain: lspd itself sends `ctl.restart zygote_secondary` (that is how
 * LSPosed injects), system_server dies as a zygote child, a generic
 * uid_cputime_show teardown race Oopses, and panic_on_oops=1 turned that into a
 * hard reboot.  With panic_on_oops=0 the restart can run to completion.
 *
 * The rootd daemon has no unlink(); this module does it from kernel space.
 * Module param `rc` = bitmask of per-path results (0 = both removed / absent ok).
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/namei.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/dcache.h>

static int y7s_p105_rc = -1;
module_param_named(rc, y7s_p105_rc, int, 0444);

static int y7s_unlink(const char *path)
{
	struct path p;
	struct dentry *d;
	const char *slash;
	char *dir;
	int rc;

	slash = strrchr(path, '/');
	if (!slash || slash == path)
		return -EINVAL;

	dir = kmalloc(strlen(path) + 1, GFP_KERNEL);
	if (!dir)
		return -ENOMEM;
	memcpy(dir, path, slash - path);
	dir[slash - path] = '\0';

	rc = kern_path(dir, LOOKUP_FOLLOW, &p);
	kfree(dir);
	if (rc)
		return rc;
	if (!p.dentry->d_inode) {
		path_put(&p);
		return -ENOENT;
	}

	inode_lock_nested(p.dentry->d_inode, I_MUTEX_PARENT);
	d = lookup_one_len(slash + 1, p.dentry, strlen(slash + 1));
	if (IS_ERR(d)) {
		inode_unlock(p.dentry->d_inode);
		path_put(&p);
		return PTR_ERR(d);
	}
	if (d->d_inode)
		rc = vfs_unlink(p.dentry->d_inode, d, NULL);
	else
		rc = 0;			/* already gone: fine */
	dput(d);
	inode_unlock(p.dentry->d_inode);
	path_put(&p);

	pr_info("y7s P105: unlink %s -> %d\n", path, rc);
	return rc;
}



static void y7s_p105_log(const char *msg, int n)
{
	struct file *fp;
	loff_t pos = 0;

	fp = filp_open("/data/local/tmp/p105.txt",
		       O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (IS_ERR(fp))
		return;
	kernel_write(fp, msg, n, &pos);
	filp_close(fp, NULL);
}

static const char * const y7s_paths[] = {
	"/data/adb/modules/zygisksu/module.prop",
	"/data/adb/modules/zygisksu/post-fs-data.sh",
	"/data/adb/modules/zygisksu/service.sh",
	"/data/adb/modules/zygisk_lsposed/module.prop",
	"/data/adb/modules/zygisk_lsposed/post-fs-data.sh",
	"/data/adb/modules/zygisk_lsposed/service.sh",
};

static int __init y7s_p105_init(void)
{
	int i, rc, bad = 0;

	for (i = 0; i < ARRAY_SIZE(y7s_paths); i++) {
		char buf[256];
		int L;
		rc = y7s_unlink(y7s_paths[i]);
		if (rc && rc != -ENOENT)
			bad |= (1 << i);
		L = scnprintf(buf, sizeof(buf), "%s rc=%d
", y7s_paths[i], rc);
		y7s_p105_log(buf, L);
	}
	{
		char buf[64];
		int L = scnprintf(buf, sizeof(buf), "== done bad=%d ==
", bad);
		y7s_p105_log(buf, L);
	}
	y7s_p105_rc = bad;
	pr_info("y7s P105: park done, bad mask=%d\n", bad);
	return 0;
}

static void __exit y7s_p105_exit(void)
{
}

module_init(y7s_p105_init);
module_exit(y7s_p105_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P105 park zygisk modules by deleting their identity files");
