/* y7s-adapt P74: koreloc-direct user copies.
 *
 * The module loader resolves UND symbols unreliably on this
 * device (junk-rename collateral): the loader-resolved
 * __arch_copy_to_user/__arch_copy_from_user point at garbage,
 * so every copy_to_user/copy_from_user in the module faults
 * (P69: 24/24 EFAULT on a valid pointer; P73: the koreloc
 * direct call heals it, dbg_giret=0). This header remaps both
 * primitives to koreloc-resolved calls so every call site is
 * covered at once.
 *
 * Keep the helper names distinct (y7s_k_*) - dispatch.c already
 * has a local y7s_copy_to_user from P70. */
#ifndef _Y7S_UACCESS_H_
#define _Y7S_UACCESS_H_

#include <linux/uaccess.h>

extern unsigned long ksu_koreloc_resolve(const char *name);

static inline unsigned long y7s_k_copy_to_user(void __user *to, const void *from, unsigned long n)
{
    unsigned long (*fn)(void __user *, const void *, unsigned long);
    if (!n)
        return 0;
    fn = (void *)ksu_koreloc_resolve("__arch_copy_to_user");
    return fn ? fn(to, from, n) : n;
}

static inline unsigned long y7s_k_copy_from_user(void *to, const void __user *from, unsigned long n)
{
    unsigned long (*fn)(void *, const void __user *, unsigned long);
    if (!n)
        return 0;
    fn = (void *)ksu_koreloc_resolve("__arch_copy_from_user");
    return fn ? fn(to, from, n) : n;
}

#undef copy_to_user
#undef copy_from_user
#define copy_to_user y7s_k_copy_to_user
#define copy_from_user y7s_k_copy_from_user

#endif /* _Y7S_UACCESS_H_ */
