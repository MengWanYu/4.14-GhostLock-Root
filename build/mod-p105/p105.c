/* y7s-adapt P105: park the zygisk modules by DELETING their identity files,
 * with a plain-text result log so we are not blind (dmesg and module params are
 * both denied to our context on this build).
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/dcache.h>
#include <linux/uaccess.h>

static int y7s_p105_rc = -1;
module_param_named(rc, y7s_p105_rc, int, 0444);

static char y7s_log[2048];
static int y7s_log_len;

static void log_add(const char *fmt, ...)
{
	va_list ap;
	int n;

	if (y7s_log_len > (int)sizeof(y7s_log) - 128)
		return;
	va_start(ap, fmt);
	n = vsnprintf(y7s_log + y7s_log_len, sizeof(y7s_log) - y7s_log_len, fmt, ap);
	va_end(ap);
	if (n > 0)
		y7s_log_len += n;
}

static void log_flush(void)
{
	struct file *fp;
	loff_t pos = 0;

	fp = filp_open("/data/adb/p105.txt",
		       O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(fp)) {
		pr_err("y7s P105: log open failed %ld\n", PTR_ERR(fp));
		return;
	}
	kernel_write(fp, y7s_log, y7s_log_len, &pos);
	filp_close(fp, NULL);
}

static int unlink_one(const char *path)
{
	struct path p;
	struct dentry *d;
	const char *slash;
	char dir[256];
	int rc;

	slash = strrchr(path, '/');
	if (!slash || slash == path || (slash - path) >= (int)sizeof(dir))
		return -EINVAL;
	memcpy(dir, path, slash - path);
	dir[slash - path] = '\0';

	rc = kern_path(dir, LOOKUP_FOLLOW, &p);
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
		rc = 0;
	dput(d);
	inode_unlock(p.dentry->d_inode);
	path_put(&p);
	return rc;
}

static const char * const paths[] = {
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

	log_add("=== p105 park start ===\n");
	for (i = 0; i < ARRAY_SIZE(paths); i++) {
		rc = unlink_one(paths[i]);
		if (rc && rc != -ENOENT)
			bad |= (1 << i);
		log_add("%s -> %d\n", paths[i], rc);
	}
	log_add("=== done bad=%d ===\n", bad);
	log_flush();
	y7s_p105_rc = bad;
	pr_info("y7s P105: done bad=%d\n", bad);
	return 0;
}

static void __exit y7s_p105_exit(void)
{
}

module_init(y7s_p105_init);
module_exit(y7s_p105_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P105 park zygisk by deletion, with file log");
