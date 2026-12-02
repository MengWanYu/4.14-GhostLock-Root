#include <linux/module.h>
#include <linux/kmod.h>
#include <linux/fs.h>
#include <linux/string.h>

static int rc_a = -999, rc_b = -999, rc_c = -999;
module_param(rc_a, int, 0444);
module_param(rc_b, int, 0444);
module_param(rc_c, int, 0444);

static int __init x2init(void)
{
	char *e1[] = { "HOME=/", "PATH=/sbin:/system/sbin:/system/bin", NULL };
	char *a1[] = { "/system/bin/sh", "-c", "echo y7s-umh-A > /dev/kmsg", NULL };
	char *a2[] = { "/data/local/tmp/y7s-boot.sh", NULL };
	char *a3[] = { "/system/bin/sh", "/data/local/tmp/y7s-boot.sh", NULL };

	pr_info("mod-exec2: start\n");
	rc_a = call_usermodehelper(a1[0], a1, e1, UMH_WAIT_PROC);
	pr_info("mod-exec2: A rc=%d\n", rc_a);
	rc_b = call_usermodehelper(a3[0], a3, e1, UMH_WAIT_PROC);
	pr_info("mod-exec2: B rc=%d\n", rc_b);
	rc_c = call_usermodehelper(a2[0], a2, e1, UMH_WAIT_PROC);
	pr_info("mod-exec2: C rc=%d\n", rc_c);
	return 0;
}
module_init(x2init);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s exec probe");
