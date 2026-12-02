#ifndef __KSU_SYMBOL_RESOLVER_H
#define __KSU_SYMBOL_RESOLVER_H

#include <linux/types.h>

void *ksu_resolve_symbol_for_functable_hook(const char *symbol_name);
unsigned long find_kernel_symbol_exact(const char *symbol_name);
int ksu_lookup_kernel_symbols(const char *const *names, unsigned long *addrs, u32 count);
void ksu_init_symbol_resolver();

#endif

/* y7s-adapt: koreloc 硬编码回退（数据符号） */
unsigned long ksu_koreloc_resolve(const char *name);
