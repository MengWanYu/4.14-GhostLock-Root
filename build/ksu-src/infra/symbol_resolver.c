#include <linux/bsearch.h>
#include <linux/kallsyms.h>
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/version.h>

#include "infra/symbol_resolver.h"

/* ---- y7s-adapt koreloc (begin) ---- */
struct koreloc_entry {
    const char *name;
    unsigned long link_addr;
};
static const struct koreloc_entry koreloc_table[] = {
    { "_text", 0xffffff8008080800UL },          /* slide 锚点（kallsyms 可查） */
    { "sys_call_table", 0xffffff8009152000UL }, /* [0]=io_setup [48]=faccessat [56]=openat [63/64]=read/write */
    { "compat_sys_call_table", 0xffffff8009155000UL },
    { "sys_ni_syscall", 0xffffff80080e29b0UL },
    { "__arm64_sys_ni_syscall", 0xffffff80080e29b0UL }, /* 4.14 无 __arm64_sys_ 包装名，映射同地址 */
    { "init_task", 0xffffff8009dfbd40UL },     /* tasks 自指对 0xffffff8009dfc248 已核对 */
    { "init_cred", 0xffffff8009e0bfb8UL },
    { "selinux_enforcing", 0xffffff80097eebf9UL },      /* P34: selinux_state.enforcing bool@state+1；旧 0x9951f54=__initdata 副本已废 */
    { "selinux_state", 0xffffff80097eebf8UL },      /* y7s-adapt P62: 设备 sel_write_load 的 avc_has_perm 首参实证；ss@+0x18 */
    { "__arch_copy_to_user", 0xffffff8009117000UL },      /* y7s-adapt P73: IDA 实测，绕装载器解析直调 */
    { "__arch_copy_from_user", 0xffffff80091169c0UL },    /* y7s-adapt P74: IDA 实测 */
    { "send_sig", 0xffffff80080c7650UL },               /* y7s-adapt P82: 软重启用，设备 symtab */
    { "find_task_by_vpid", 0xffffff80080ded68UL },      /* y7s-adapt P82: 同上（SYM19 同址） */
    { "sys_reboot", 0xffffff80080daeacUL },             /* y7s-adapt P83: donor System.map，slot142 转发 */
    { "security_hook_heads", KSU_KORELOC_SECURITY_HOOK_HEADS },
    /* { "security_hook_heads", …}：地址待 donor vmlinux 算出 offsetof(file_open)
     * 后由构建脚本注入（见 scripts/ksu_build.sh 注释）。 */
};
static unsigned long koreloc_slide = 0;
static bool koreloc_ready = false;

unsigned long ksu_koreloc_resolve(const char *name)
{
    size_t i;
    if (!name)
        return 0;
    for (i = 0; i < ARRAY_SIZE(koreloc_table); i++) {
        if (strcmp(koreloc_table[i].name, name) == 0)
            return koreloc_table[i].link_addr + (koreloc_ready ? koreloc_slide : 0);
    }
    return 0;
}
EXPORT_SYMBOL(ksu_koreloc_resolve);

/* y7s-adapt P27: extern for the slide anchor (arm64 cacheflush) */
extern void __flush_dcache_area(void *, size_t);
static void __init koreloc_init(void)
{
    unsigned long rt = kallsyms_lookup_name("_text");
    if (!rt) {
        /* y7s-adapt P27: vendor kallsyms is PRUNED ("_text" absent).
         * Fall back to __flush_dcache_area: static 0xffffff80080a3f00,
         * present in the pruned kallsyms, AND one of the 19 und_abs
         * pre-solidified imports - so even without kallsyms this
         * module's relocated reference already carries the slide.
         * slide-0 on a KASLR boot made koreloc resolve sys_call_table
         * to unslid memory and the hook init jump into garbage
         * (IABT, see dumps/pstore pstore-insmod4). */
        unsigned long anchor = kallsyms_lookup_name("__flush_dcache_area");
        if (!anchor)
            anchor = (unsigned long)&__flush_dcache_area;
        koreloc_slide = anchor - 0xffffff80080a3f00UL;
        pr_info("koreloc: _text pruned from kallsyms, anchor slide = 0x%lx\n", koreloc_slide);
    } else {
        koreloc_slide = rt - 0xffffff8008080800UL;
    }
    koreloc_ready = true;
    pr_info("koreloc: slide = 0x%lx\n", koreloc_slide);
}
/* ---- y7s-adapt koreloc (end) ---- */

// https://github.com/torvalds/linux/commit/89245600941e4e0f87d77f60ee269b5e61ef4e49
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define USE_KCFI 1
#else
#define USE_KCFI 0
#endif

#if !USE_KCFI
static const char cfi_suffix[] = ".cfi_jt";
static const size_t cfi_suffix_len = sizeof(cfi_suffix) - 1;
#endif

// It's not guaranteed to have this symbol exist in 5.x kernel
// https://github.com/torvalds/linux/commit/d721def7392a7348ffb9f3583b264239cbd3702c
// https://github.com/gregkh/linux/commit/2aa861ec72908b4bdc20d74725dc1c8c71a8d214
// https://github.com/gregkh/linux/commit/318a206633c248d876ea72f7133d2a2e50ad7e35
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 19, 0)
#define ALWAYS_HAVE_ON_EACH_SYMBOL 1
#else
#define ALWAYS_HAVE_ON_EACH_SYMBOL 0
#endif

#if !ALWAYS_HAVE_ON_EACH_SYMBOL
static int (*kallsyms_on_each_symbol_fn)(int (*fn)(void *, const char *, struct module *, unsigned long),
                                         void *data) = NULL;
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define HAVE_ON_EACH_MATCH_SYMBOL 1
#else
#define HAVE_ON_EACH_MATCH_SYMBOL 0
#endif

// https://github.com/torvalds/linux/commit/4dc533e0f2c04174e1ae4aa98e7cffc1c04b9998
#if HAVE_ON_EACH_MATCH_SYMBOL
static int (*kallsyms_on_each_match_symbol_fn)(int (*fn)(void *, unsigned long), const char *name, void *data) = NULL;
static int find_kernel_symbol_exact_cb(void *data, unsigned long addr)
{
    *(unsigned long *)data = addr;
    return 1;
}
#endif

struct ksu_lookup_symbol_ctx {
    const char *symbol_name;
    size_t symbol_len;
    void *match;
};

unsigned long __nocfi find_kernel_symbol_exact(const char *symbol_name)
{
    unsigned long addr = 0;
#if HAVE_ON_EACH_MATCH_SYMBOL
    if (likely(kallsyms_on_each_match_symbol_fn)) {
        kallsyms_on_each_match_symbol_fn(find_kernel_symbol_exact_cb, symbol_name, &addr);
        return addr;
    }
#endif
    char *module_name = NULL;
    char buf[KSYM_SYMBOL_LEN];

    addr = kallsyms_lookup_name(symbol_name);
    // check if it is kernel symbol
    kallsyms_lookup(addr, NULL, NULL, &module_name, buf);
    if (unlikely(module_name)) {
        pr_warn("ignore symbol %s of module %s\n", symbol_name, module_name);
        return 0;
    }
    if (!addr) {
        /* y7s-adapt: kallsyms 查不到（数据符号）时回退 koreloc 硬编码表。 */
        return ksu_koreloc_resolve(symbol_name);
    }
    return addr;
}

static inline bool ksu_symbol_has_suffix(const char *name, size_t name_len, const char *suffix, size_t suffix_len)
{
    return name_len >= suffix_len && strcmp(name + name_len - suffix_len, suffix) == 0;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
static int lookup_symbol_variant_cb(void *data, const char *name, unsigned long addr)
#else
static int lookup_symbol_variant_cb(void *data, const char *name, struct module *mod, unsigned long addr)
#endif
{
    struct ksu_lookup_symbol_ctx *ctx = data;
    size_t name_len;

    if (!name || !addr)
        return 0;

    name_len = strlen(name);

    if (strcmp(name, ctx->symbol_name) != 0) {
        if (name_len <= ctx->symbol_len || strncmp(name, ctx->symbol_name, ctx->symbol_len) != 0 ||
            (name[ctx->symbol_len] != '.' && name[ctx->symbol_len] != '$'))
            return 0;
    }

#if !USE_KCFI
    if (ksu_symbol_has_suffix(name, name_len, cfi_suffix, cfi_suffix_len)) {
        ctx->match = (void *)addr;
        pr_info("use .cfi_jt variant: %s\n", name);
        return 1;
    }
#endif

    if (!ctx->match) {
        ctx->match = (void *)addr;
        pr_info("found variant: %s\n", name);
#if USE_KCFI
        return 1;
#endif
    }

    return 0;
}

static __nocfi void *resolve_symbol_variant(const char *symbol_name, size_t symbol_len)
{
    struct ksu_lookup_symbol_ctx ctx = {
        .symbol_name = symbol_name,
        .symbol_len = symbol_len,
    };

#if !ALWAYS_HAVE_ON_EACH_SYMBOL
    if (kallsyms_on_each_symbol_fn) {
        kallsyms_on_each_symbol_fn(lookup_symbol_variant_cb, &ctx);
    }
    // TODO: iterate kallsyms by sprint_symbol
#else
    kallsyms_on_each_symbol(lookup_symbol_variant_cb, &ctx);
#endif
    return ctx.match;
}

void *ksu_resolve_symbol_for_functable_hook(const char *symbol_name)
{
    void *addr;
    size_t symbol_len;

    if (!symbol_name || !symbol_name[0])
        return NULL;

    symbol_len = strlen(symbol_name);

    // Prefer find_kernel_symbol_exact since it uses binary search in higher kernel version

#if !USE_KCFI
    // Try .cfi_jt suffix first
    char cfi_name[KSYM_NAME_LEN];
    snprintf(cfi_name, sizeof(cfi_name), "%s.cfi_jt", symbol_name);
    addr = (void *)find_kernel_symbol_exact(cfi_name);
    if (addr)
        return addr;

    addr = resolve_symbol_variant(symbol_name, symbol_len);
    if (addr)
        return addr;

    return (void *)find_kernel_symbol_exact(symbol_name);
#else
    addr = (void *)find_kernel_symbol_exact(symbol_name);
    if (addr)
        return addr;

    return resolve_symbol_variant(symbol_name, symbol_len);
#endif
}

struct ksu_batch_entry {
    const char *name;
    unsigned long addr;
    u32 idx;
};

struct ksu_batch_ctx {
    struct ksu_batch_entry *entries; // sorted by name
    u32 count;
    u32 remaining;
    char key[KSYM_NAME_LEN];
};

static int ksu_batch_entry_cmp(const void *a, const void *b)
{
    return strcmp(((const struct ksu_batch_entry *)a)->name, ((const struct ksu_batch_entry *)b)->name);
}

static int ksu_batch_key_cmp(const void *key, const void *elt)
{
    return strcmp(key, ((const struct ksu_batch_entry *)elt)->name);
}

/*
 * Match one kallsyms entry against the requested names. Same rule as
 * ksuinit's /proc/kallsyms walk: the kernel name is cut at the first '$',
 * else at ".llvm.", and the first match in kallsyms order wins.
 * Returns 1 to stop the walk once every name is resolved.
 */
static int ksu_batch_match(struct ksu_batch_ctx *ctx, const char *name, unsigned long addr)
{
    struct ksu_batch_entry *e, *end = ctx->entries + ctx->count;
    const char *cut, *key = name;
    size_t len;

    if (fatal_signal_pending(current))
        return -EINTR;
    if (!name || !addr)
        return 0;

    cut = strchr(name, '$');
    if (!cut)
        cut = strstr(name, ".llvm.");
    if (cut) {
        len = cut - name;
        if (!len || len >= sizeof(ctx->key))
            return 0;
        memcpy(ctx->key, name, len);
        ctx->key[len] = '\0';
        key = ctx->key;
    }

    e = bsearch(key, ctx->entries, ctx->count, sizeof(*e), ksu_batch_key_cmp);
    if (!e)
        return 0;
    // The same name may be requested more than once.
    while (e > ctx->entries && !strcmp(e[-1].name, key))
        e--;
    for (; e < end && !strcmp(e->name, key); e++) {
        if (!e->addr) {
            e->addr = addr;
            ctx->remaining--;
        }
    }
    return ctx->remaining ? 0 : 1;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
static int ksu_batch_cb(void *data, const char *name, unsigned long addr)
{
    return ksu_batch_match(data, name, addr);
}
#else
static int ksu_batch_cb(void *data, const char *name, struct module *mod, unsigned long addr)
{
    // vmlinux symbols come first; like ksuinit, stop at module symbols.
    if (mod)
        return 1;
    return ksu_batch_match(data, name, addr);
}
#endif

#if HAVE_ON_EACH_MATCH_SYMBOL
// Equal names are ordered by address, i.e. kallsyms order: keep the first.
static int ksu_first_match_cb(void *data, unsigned long addr)
{
    *(unsigned long *)data = addr;
    return 1;
}

// Indexed per-name lookups, which also strip ".llvm." where the kernel does.
static __nocfi int ksu_batch_lookup_indexed(struct ksu_batch_ctx *ctx)
{
    u32 i;

    if (!kallsyms_on_each_match_symbol_fn)
        return 0;
    for (i = 0; i < ctx->count && ctx->remaining; i++) {
        struct ksu_batch_entry *e = &ctx->entries[i];

        if (e->addr)
            continue;
        kallsyms_on_each_match_symbol_fn(ksu_first_match_cb, e->name, &e->addr);
        if (!e->addr)
            continue;
        ctx->remaining--;
        // Duplicate requests share the result.
        while (i + 1 < ctx->count && !strcmp(ctx->entries[i + 1].name, e->name)) {
            ctx->entries[++i].addr = e->addr;
            ctx->remaining--;
        }
        if (fatal_signal_pending(current))
            return -EINTR;
    }
    return 0;
}
#endif

/*
 * Resolve @count kernel image symbols. NULL entries in @names are skipped.
 * @addrs[i] is 0 for names that do not resolve. Returns the number of
 * resolved names, or -errno.
 *
 * 6.1+ kernels index kallsyms by name, so names are looked up one by one
 * there; whatever that misses ('$' suffixes, ".llvm." on 6.12+, unknown
 * names) and every name on older kernels, where a lookup by name is a linear
 * scan, is resolved by a single kallsyms walk.
 */
int __nocfi ksu_lookup_kernel_symbols(const char *const *names, unsigned long *addrs, u32 count)
{
    struct ksu_batch_ctx *ctx;
    int ret = 0;
    u32 i, n = 0;

    ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx)
        return -ENOMEM;
    ctx->entries = kvmalloc_array(count, sizeof(*ctx->entries), GFP_KERNEL);
    if (!ctx->entries) {
        kfree(ctx);
        return -ENOMEM;
    }

    for (i = 0; i < count; i++) {
        addrs[i] = 0;
        if (!names[i])
            continue;
        ctx->entries[n].name = names[i];
        ctx->entries[n].addr = 0;
        ctx->entries[n].idx = i;
        n++;
    }
    ctx->count = n;
    ctx->remaining = n;
    sort(ctx->entries, n, sizeof(*ctx->entries), ksu_batch_entry_cmp, NULL);

#if HAVE_ON_EACH_MATCH_SYMBOL
    if (n)
        ret = ksu_batch_lookup_indexed(ctx);
#endif

    if (ret >= 0 && ctx->remaining) {
#if !ALWAYS_HAVE_ON_EACH_SYMBOL
        if (kallsyms_on_each_symbol_fn) {
            ret = kallsyms_on_each_symbol_fn(ksu_batch_cb, ctx);
            if (ret >= 0) {
                /* y7s-adapt: kallsyms 走完后残余的（数据符号）回退 koreloc。 */
                u32 k;
                for (k = 0; k < ctx->count; k++) {
                    if (!ctx->entries[k].addr) {
                        ctx->entries[k].addr = ksu_koreloc_resolve(ctx->entries[k].name);
                        if (ctx->entries[k].addr)
                            ctx->remaining--;
                    }
                }
                ret = 0;
            }
        } else {
            // No kallsyms walker: fall back to exact per-name lookups.
            for (i = 0; i < n; i++) {
                if (ctx->entries[i].addr)
                    continue;
                ctx->entries[i].addr = find_kernel_symbol_exact(ctx->entries[i].name);
                if (fatal_signal_pending(current)) {
                    ret = -EINTR;
                    break;
                }
                cond_resched();
            }
        }
#else
        ret = kallsyms_on_each_symbol(ksu_batch_cb, ctx);
#endif
    }

    if (ret >= 0) {
        ret = 0;
        for (i = 0; i < n; i++) {
            addrs[ctx->entries[i].idx] = ctx->entries[i].addr;
            if (ctx->entries[i].addr)
                ret++;
        }
    }

    kvfree(ctx->entries);
    kfree(ctx);
    return ret;
}

void __init ksu_init_symbol_resolver()
{
    koreloc_init(); /* y7s-adapt */
#if !ALWAYS_HAVE_ON_EACH_SYMBOL
    kallsyms_on_each_symbol_fn = find_kernel_symbol_exact("kallsyms_on_each_symbol");
    if (!kallsyms_on_each_symbol_fn) {
        pr_warn("kallsyms_on_each_symbol not found!\n");
    }
#endif
#if HAVE_ON_EACH_MATCH_SYMBOL
    kallsyms_on_each_match_symbol_fn = find_kernel_symbol_exact("kallsyms_on_each_match_symbol");
    if (!kallsyms_on_each_match_symbol_fn) {
        pr_warn("kallsyms_on_each_match_symbol not found!\n");
    }
#endif
}

/* y7s-adapt P26: vendor inlines __rcu_read_lock (no out-of-line body,
 * no export, missing from kallsyms) while __rcu_read_unlock stays
 * out-of-line and exported. Provide the identical semantics locally:
 * nesting counter at task+0x4A8, the same field the vendor
 * __rcu_read_unlock decompile decrements. */
void __rcu_read_lock(void)
{
    int *nesting = (int *)((char *)current + 0x4A8);
    (*nesting)++;
}
