/* y7s-adapt P95: safety flag delivery - re-disable zygisksu after the
 * isolation experiment proved that ksud post-fs-data HANGS forever when
 * the zygisksu module is enabled (vendor anti-tamper blocks the mount).
 * zygisk_lsposed already has its disable flag; this restores zygisksu's.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/string.h>
#include <linux/slab.h>

static int y7s_p95_rc = -1;

static int __init y7s_p95_init(void)
{
    struct file *fp;
    const char *p = "/data/adb/modules/zygisksu/disable";

    fp = filp_open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (IS_ERR(fp)) {
        pr_err("y7s P95: open failed: %ld\n", PTR_ERR(fp));
        y7s_p95_rc = (int)PTR_ERR(fp);
        return 0;
    }
    filp_close(fp, NULL);
    pr_info("y7s P95: zygisksu re-disabled\n");
    y7s_p95_rc = 0;
    return 0;
}
module_init(y7s_p95_init);

static void __exit y7s_p95_exit(void)
{
}
module_exit(y7s_p95_exit);

MODULE_LICENSE("GPL");
module_param_named(rc, y7s_p95_rc, int, 0444);
