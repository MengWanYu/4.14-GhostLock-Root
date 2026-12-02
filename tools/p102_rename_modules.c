/* y7s-adapt P102: park the zygisk module dirs by renaming them.
 *
 * Creating a `disable` flag under /data/adb/modules/<id>/ is refused (no
 * add_name on that label, even from kernel space in init's context), but
 * unlink() of a child worked in P96 -- so renaming the module directory itself
 * is the next lever.  Renamed to <id>.off, KernelSU simply does not see the
 * module, which gives us a stable baseline: opening the manager can no longer
 * trigger a zygisk mount before our safety valves are in place.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/namei.h>
#include <linux/fs.h>
#include <linux/dcache.h>

static int y7s_p102_rc = -1;
module_param_named(rc, y7s_p102_rc, int, 0444);

struct split {
	char dir[256];
	const char *name;
};

static int util_split(const char *path, struct split *s)
{
	const char *slash = strrchr(path, '/');

	if (!slash || slash == path || (slash - path) >= (int)sizeof(s->dir))
		return -EINVAL;
	memcpy(s->dir, path, slash - path);
	s->dir[slash - path] = '\0';
	s->name = slash + 1;
	return 0;
}

static int y7s_rename(const char *oldpath, const char *newpath)
{
	struct split so, sn;
	struct path po, pn;
	struct dentry *do_, *dn;
	struct inode *d1, *d2;
	int rc;

	if (util_split(oldpath, &so) || util_split(newpath, &sn))
		return -EINVAL;

	rc = kern_path(so.dir, LOOKUP_FOLLOW, &po);
	if (rc) {
		pr_err("y7s P102: %s -> %d\n", so.dir, rc);
		return rc;
	}
	rc = kern_path(sn.dir, LOOKUP_FOLLOW, &pn);
	if (rc) {
		path_put(&po);
		return rc;
	}
	d1 = d_inode(po.dentry);
	d2 = d_inode(pn.dentry);

	inode_lock_nested(d1, I_MUTEX_PARENT);
	if (d2 != d1)
		inode_lock_nested(d2, I_MUTEX_CHILD);

	do_ = lookup_one_len(so.name, po.dentry, strlen(so.name));
	if (IS_ERR(do_)) {
		rc = PTR_ERR(do_);
		goto out;
	}
	dn = lookup_one_len(sn.name, pn.dentry, strlen(sn.name));
	if (IS_ERR(dn)) {
		dput(do_);
		rc = PTR_ERR(dn);
		goto out;
	}
	if (!d_inode(do_))
		rc = -ENOENT;
	else
		rc = vfs_rename(d1, do_, d2, dn, NULL, 0);
	dput(dn);
	dput(do_);
out:
	if (d2 != d1)
		inode_unlock(d2);
	inode_unlock(d1);
	path_put(&pn);
	path_put(&po);
	pr_info("y7s P102: rename %s -> %s rc=%d\n", oldpath, newpath, rc);
	return rc;
}

static int __init y7s_p102_init(void)
{
	int rc1, rc2;

	rc1 = y7s_rename("/data/adb/modules/zygisksu",
			 "/data/adb/modules/zygisksu.off");
	rc2 = y7s_rename("/data/adb/modules/zygisk_lsposed",
			 "/data/adb/modules/zygisk_lsposed.off");
	y7s_p102_rc = (rc1 ? 1 : 0) | (rc2 ? 2 : 0);
	pr_info("y7s P102: done mask=%d\n", y7s_p102_rc);
	return 0;
}

static void __exit y7s_p102_exit(void)
{
}

module_init(y7s_p102_init);
module_exit(y7s_p102_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P102 park zygisk module dirs");
