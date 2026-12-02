/*
 * hello.c — y7s 4.14.186 源码树 out-of-tree 模块冒烟测试
 * 目标：验证该树可以编出带 .modinfo / vermagic 的 arm64 .ko
 */
#include <linux/module.h>
#include <linux/kernel.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("y7s build-env");
MODULE_DESCRIPTION("minimal out-of-tree smoketest module");

static int __init hello_init(void)
{
	pr_info("y7s smoketest: hello loaded\n");
	return 0;
}

static void __exit hello_exit(void)
{
	pr_info("y7s smoketest: hello unloaded\n");
}

module_init(hello_init);
module_exit(hello_exit);
