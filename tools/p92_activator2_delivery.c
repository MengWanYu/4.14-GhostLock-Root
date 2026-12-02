/* y7s-adapt P92: kernel-side zip delivery into the manager's own cache.
 *
 * The module-install flow needs a URI the manager app can open without any
 * scoped-storage permission. Its FileProvider exposes cache-path "." -> the
 * app's internal cache dir, and an app reading its own cache needs no
 * permission. The zips sit on /data/media/0/Download (the sdcardfs backing
 * store - readable from kernel space, unlike the /sdcard FUSE view).
 *
 * This module copies the three smoke zips from Download into
 * /data/data/me.weishu.kernelsu/cache/ so the manager can install them via
 *   content://me.weishu.kernelsu.fileprovider/cache/<name>
 * No embedding, no rebuild of the manager: one delivery module serves any
 * zip pushed to Download (edit the table).
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/string.h>
#include <linux/slab.h>

static int y7s_p92_rc = -1;

struct p92_pair {
    const char *src;
    const char *dst;
};

static const struct p92_pair y7s_p92_files[] = {
    { "/data/media/0/Download/y7s-activator2.zip",
      "/data/data/me.weishu.kernelsu/cache/activator2.zip" },
};

static int y7s_p92_copy_one(const char *src, const char *dst)
{
    struct file *in, *out;
    loff_t off_in = 0, off_out = 0;
    char *buf;
    ssize_t r, w;
    size_t total = 0;

    in = filp_open(src, O_RDONLY, 0);
    if (IS_ERR(in)) {
        pr_err("y7s P92: open src %s: %ld\n", src, PTR_ERR(in));
        return (int)PTR_ERR(in);
    }
    out = filp_open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (IS_ERR(out)) {
        pr_err("y7s P92: open dst %s: %ld\n", dst, PTR_ERR(out));
        filp_close(in, NULL);
        return (int)PTR_ERR(out);
    }

    buf = kmalloc(65536, GFP_KERNEL);
    if (!buf) {
        filp_close(out, NULL);
        filp_close(in, NULL);
        return -ENOMEM;
    }

    while ((r = kernel_read(in, buf, 65536, &off_in)) > 0) {
        w = kernel_write(out, buf, r, &off_out);
        if (w != r) {
            pr_err("y7s P92: write %s short %zd/%zd\n", dst, w, r);
            kfree(buf);
            filp_close(out, NULL);
            filp_close(in, NULL);
            return -EIO;
        }
        total += r;
    }
    kfree(buf);
    filp_close(out, NULL);
    filp_close(in, NULL);
    pr_info("y7s P92: %s -> %s (%zu bytes)\n", src, dst, total);
    return (r == 0) ? (int)total : (int)r;
}

static int __init y7s_p92_init(void)
{
    int i, ret = 0;
    int ok = 0;

    for (i = 0; i < ARRAY_SIZE(y7s_p92_files); i++) {
        ret = y7s_p92_copy_one(y7s_p92_files[i].src, y7s_p92_files[i].dst);
        if (ret < 0) {
            pr_err("y7s P92: copy %d failed: %d\n", i, ret);
        } else {
            ok++;
        }
    }
    y7s_p92_rc = ok;
    pr_info("y7s P92: delivered %d/%zu files\n", ok, ARRAY_SIZE(y7s_p92_files));
    return 0;
}
module_init(y7s_p92_init);

static void __exit y7s_p92_exit(void)
{
}
module_exit(y7s_p92_exit);

MODULE_LICENSE("GPL");
module_param_named(rc, y7s_p92_rc, int, 0444);
