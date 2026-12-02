/*
 * undef.c — KBUILD_MODPOST_WARN 未定义符号行为探针
 * 故意引用一个内核里不存在的符号：用来实测 modpost 在
 *   (a) 未设 KBUILD_MODPOST_WARN 时是否硬失败
 *   (b) 设了 KBUILD_MODPOST_WARN=1 时是否放行并产出带 U 符号的 .ko
 * 这是后续 koreloc（SHN_ABS 固化）路线成立与否的前提。
 */
#include <linux/module.h>
#include <linux/kernel.h>

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("undefined-symbol probe for KBUILD_MODPOST_WARN");

extern int y7s_missing_symbol_probe(void);

static int __init undef_init(void)
{
	return y7s_missing_symbol_probe();
}

static void __exit undef_exit(void)
{
}

module_init(undef_init);
module_exit(undef_exit);
