/* y7s-adapt P111: copy zygote maps out for injection forensics. */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#define CHUNK (64*1024)
static int one(const char *src, const char *dst)
{
	struct file *fi, *fo; loff_t pi = 0, po = 0; char *buf; ssize_t n; int total = 0;
	buf = kmalloc(CHUNK, GFP_KERNEL);
	if (!buf) return -ENOMEM;
	fi = filp_open(src, O_RDONLY, 0);
	if (IS_ERR(fi)) { kfree(buf); return PTR_ERR(fi); }
	fo = filp_open(dst, O_WRONLY|O_CREAT|O_TRUNC, 0644);
	if (IS_ERR(fo)) { filp_close(fi,NULL); kfree(buf); return PTR_ERR(fo); }
	while (total < 8*1024*1024) {
		n = kernel_read(fi, buf, CHUNK, &pi);
		if (n <= 0) break;
		if (kernel_write(fo, buf, n, &po) != n) break;
		total += n;
	}
	filp_close(fo,NULL); filp_close(fi,NULL); kfree(buf);
	pr_info("y7s P111: %s -> %d bytes\n", dst, total);
	return total;
}
static int __init y7s_p111_init(void)
{
	int a = one("/proc/19393/maps", "/sdcard/maps_zygote64.txt");
	int b = one("/proc/19588/maps", "/sdcard/maps_zygote32.txt");
	pr_info("y7s P111: done %d %d\n", a, b);
	return 0;
}
static void __exit y7s_p111_exit(void) {}
module_init(y7s_p111_init);
module_exit(y7s_p111_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P111 zygote maps dumper");
