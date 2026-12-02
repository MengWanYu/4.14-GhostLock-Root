/* y7s-adapt P107: copy a file out of /data/adb to /sdcard.
 * Needed because the rootd writehex channel is unreliable and shell cannot read
 * /data/adb.  Module file ops run in the caller's context (rootd = init domain),
 * which has both read on /data/adb and write on /sdcard.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

static char *src = "/data/adb/modules/zygisk_lsposed/manager.apk";
static char *dst = "/sdcard/lsposed-manager.apk";
module_param(src, charp, 0444);
module_param(dst, charp, 0444);

static int y7s_p107_bytes = -1;
module_param_named(bytes, y7s_p107_bytes, int, 0444);

static char y7s_log[512];
static int y7s_log_len;
static void lg(const char *fmt, ...)
{
	va_list ap; int n;
	if (y7s_log_len > (int)sizeof(y7s_log) - 96) return;
	va_start(ap, fmt);
	n = vsnprintf(y7s_log + y7s_log_len, sizeof(y7s_log) - y7s_log_len, fmt, ap);
	va_end(ap);
	if (n > 0) y7s_log_len += n;
}
static void flush(void)
{
	struct file *fp; loff_t pos = 0;
	fp = filp_open("/data/local/tmp/p107.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(fp)) return;
	kernel_write(fp, y7s_log, y7s_log_len, &pos);
	filp_close(fp, NULL);
}

#define CHUNK (64*1024)
static int __init y7s_p107_init(void)
{
	struct file *fi, *fo;
	loff_t pi = 0, po = 0;
	char *buf; ssize_t n; int total = 0;

	lg("=== p107 cp ===\n");
	buf = kmalloc(CHUNK, GFP_KERNEL);
	if (!buf) return -ENOMEM;
	fi = filp_open(src, O_RDONLY, 0);
	if (IS_ERR(fi)) { lg("open src %ld\n", PTR_ERR(fi)); kfree(buf); flush(); return 0; }
	fo = filp_open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(fo)) { lg("open dst %ld\n", PTR_ERR(fo)); filp_close(fi, NULL); kfree(buf); flush(); return 0; }
	while (total < 32*1024*1024) {
		n = kernel_read(fi, buf, CHUNK, &pi);
		if (n <= 0) break;
		if (kernel_write(fo, buf, n, &po) != n) { lg("short write at %d\n", total); break; }
		total += n;
	}
	lg("copied %d bytes\n", total);
	filp_close(fo, NULL); filp_close(fi, NULL); kfree(buf);
	y7s_p107_bytes = total;
	flush();
	return 0;
}
static void __exit y7s_p107_exit(void) {}
module_init(y7s_p107_init);
module_exit(y7s_p107_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P107 copy file out of /data/adb");
