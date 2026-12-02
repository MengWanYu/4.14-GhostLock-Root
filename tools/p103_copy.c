/* y7s-adapt P103: kernel-space file copy (fast evidence extraction).
 *
 * The rootd property channel moves 44 bytes per property; reading a 256 KB
 * pstore log that way both takes minutes and wedges the daemon.  A module's
 * filp_open/kernel_read/kernel_write run in the *caller's* context (the rootd
 * daemon = u:r:init:s0), so this copies any readable file to any writable path
 * in one shot, after which a plain `adb pull` works.
 *
 * Default: /sys/fs/pstore/console-ramoops -> /data/local/tmp/pstore.bin
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/slab.h>

static char *src = "/sys/fs/pstore/console-ramoops";
static char *dst = "/data/local/tmp/pstore.bin";
module_param(src, charp, 0444);
module_param(dst, charp, 0444);

static int y7s_p103_bytes = -1;
module_param_named(bytes, y7s_p103_bytes, int, 0444);

#define CHUNK (64 * 1024)
#define MAXTOTAL (8 * 1024 * 1024)

static int __init y7s_p103_init(void)
{
	struct file *fi, *fo;
	loff_t pos_i = 0, pos_o = 0;
	char *buf;
	ssize_t n;
	int total = 0;

	buf = kmalloc(CHUNK, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	fi = filp_open(src, O_RDONLY, 0);
	if (IS_ERR(fi)) {
		pr_err("y7s P103: open src %s -> %ld\n", src, PTR_ERR(fi));
		kfree(buf);
		return 0;
	}
	fo = filp_open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(fo)) {
		pr_err("y7s P103: open dst %s -> %ld\n", dst, PTR_ERR(fo));
		filp_close(fi, NULL);
		kfree(buf);
		return 0;
	}

	while (total < MAXTOTAL) {
		n = kernel_read(fi, buf, CHUNK, &pos_i);
		if (n <= 0)
			break;
		if (kernel_write(fo, buf, n, &pos_o) != n) {
			pr_err("y7s P103: short write at %d\n", total);
			break;
		}
		total += n;
	}

	pr_info("y7s P103: copied %d bytes %s -> %s\n", total, src, dst);
	filp_close(fo, NULL);
	filp_close(fi, NULL);
	kfree(buf);
	y7s_p103_bytes = total;
	return 0;
}

static void __exit y7s_p103_exit(void)
{
}

module_init(y7s_p103_init);
module_exit(y7s_p103_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P103 kernel file copy");
