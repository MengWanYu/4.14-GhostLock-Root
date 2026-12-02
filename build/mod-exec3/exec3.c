#include <linux/module.h>
#include <linux/kmod.h>

static int rc_a = -999, rc_b = -999;
module_param(rc_a, int, 0444);
module_param(rc_b, int, 0444);

static int __init x3init(void)
{
	char *e[] = { "HOME=/", "PATH=/sbin:/system/sbin:/system/bin", NULL };
	char *a[] = { "/system/bin/sh", "/data/local/tmp/y7s-boot.sh", NULL };
	char *b[] = { "/data/local/tmp/y7s-boot.sh", NULL };

	rc_a = call_usermodehelper(a[0], a, e, UMH_WAIT_PROC);
	pr_info("mod-exec3: A rc=%d\n", rc_a);
	rc_b = call_usermodehelper(b[0], b, e, UMH_WAIT_PROC);
	pr_info("mod-exec3: B rc=%d\n", rc_b);
	return 0;
}
module_init(x3init);
MODULE_LICENSE("GPL");
