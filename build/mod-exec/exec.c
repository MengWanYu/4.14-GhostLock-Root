#include <linux/module.h>
#include <linux/kmod.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/namei.h>

static int __init xinit(void)
{
	char *argv[] = { "/system/bin/sh", "/data/local/tmp/y7s-boot.sh", NULL };
	char *envp[] = { "HOME=/", "PATH=/sbin:/system/sbin:/system/bin:/system/xbin", NULL };
	int r;
	pr_info("mod-exec: firing /data/local/tmp/y7s-boot.sh\n");
	r = call_usermodehelper(argv[0], argv, envp, UMH_WAIT_PROC);
	pr_info("mod-exec: call_usermodehelper rc=%d\n", r);
	return 0;
}

static void __exit xexit(void)
{
	pr_info("mod-exec: unloaded\n");
}

module_init(xinit);
module_exit(xexit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s root exec bridge launcher");
