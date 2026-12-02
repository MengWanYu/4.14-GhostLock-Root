/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 */


/* ---- y7s-adapt 4.14 compat (begin) ---- */
#include <linux/version.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 17, 0)
/* arm64 4.14 没有独立 p4d 层。PGTABLE_LEVELS==4 时 pgtable-types.h 已自带
 * asm-generic/5level-fixup.h（p4d_t/p4d_offset/p4d_none/p4d_bad 折叠宏全套），
 * 只需把 asm/pgtable.h 引进来（本文件原本只被间接带到）。 */
#include <asm/pgtable.h>
#define __pte_to_phys(pte) (pte_val(pte) & PHYS_MASK & PAGE_MASK)
#define __pmd_to_phys(pmd) (pmd_val(pmd) & PHYS_MASK & PAGE_MASK)
#define __flush_icache_range(start, end) flush_icache_range(start, end)
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
/* copy_to_kernel_nofault 是 5.8+ 的名字，4.14 叫 probe_kernel_write。 */
#define copy_to_kernel_nofault(dst, src, len) probe_kernel_write(dst, src, len)
#endif
/* set_fixmap_offset / clear_fixmap / FIX_TEXT_POKE0：4.14.186 的
 * asm-generic/fixmap.h 与 arm64 fixmap.h 已全部提供，无需 shim。 */
/* ---- y7s-adapt 4.14 compat (end) ---- */

#ifdef __aarch64__

#include "../patch_memory.h"
#include "klog.h" // IWYU pragma: keep
#include "linux/cpumask.h"
#include "linux/gfp.h" // IWYU pragma: keep
#include "linux/uaccess.h"
#include "linux/stop_machine.h"
#include "asm/cacheflush.h"
#include "asm-generic/fixmap.h"

// https://github.com/fuqiuluo/ovo/blob/f7da411458e87d32438dc14fce5a3313ed0c967e/ovo/mmuhack.c#L21

// Translate a kernel virtual address to a physical address by walking the
// init_mm page tables. Returns the physical address on success, or writes
// a non-zero error to *err. Callers must check *err before using the result,
// since physical address 0 is a valid address.
unsigned long phys_from_virt(unsigned long addr, int *err)
{
    /* y7s-adapt P30: device mm_struct is +8B vs donor headers (donor
     * mm_users/mm_count @+0x48, device @+0x50 — init_mm image bytes).
     * Device pgd @+0x48, not donor +0x40. Verified live: *(init_mm
     * +0x48+slide) = swapper_pg_dir runtime (RO-protected, write at
     * +0x20 faults ESR 9600004f, dumps/p2rd1-pstore). PGDIR_SHIFT=30 /
     * PTRS_PER_PGD=512 per VA_BITS=39 (device pstore "39-bit VAs"). */
    pgd_t *pgd;
    p4d_t *p4d;
    pud_t *pud;
    pmd_t *pmd;
    pte_t *pte;

    *err = 0;

    /* y7s-adapt P37: 必须解引用 —— *(init_mm+0x48) 才是 swapper_pg_dir。
     * P30 首版漏了 deref，把字段地址当 pgd 数组基址 → 读 init_mm 内部
     * 垃圾 → pgd_none → -ENOENT(-2)，syscall 表 patch 从未成功过
     * ("failed to patch kernel address ...: -2" 三个 boot 实证)。 */
    pgd = *(pgd_t **)((char *)&init_mm + 0x48) + ((addr >> 30) & 0x1FF);
    if (pgd_none(*pgd) || pgd_bad(*pgd))
        goto fail;

    p4d = p4d_offset(pgd, addr);
    if (p4d_none(*p4d) || p4d_bad(*p4d))
        goto fail;
#if defined(p4d_leaf)
    if (p4d_leaf(*p4d)) {
        return __p4d_to_phys(*p4d) + ((addr & ~P4D_MASK));
    }
#endif

    pud = pud_offset(p4d, addr);
    if (pud_none(*pud) || pud_bad(*pud))
        goto fail;
#if defined(pud_leaf)
    if (pud_leaf(*pud)) {
        return __pud_to_phys(*pud) + ((addr & ~PUD_MASK));
    }
#endif

    pmd = pmd_offset(pud, addr);
#if defined(pmd_leaf)
    if (pmd_leaf(*pmd)) {
        return __pmd_to_phys(*pmd) + ((addr & ~PMD_MASK));
    }
#elif defined(pmd_sect)
    /* y7s-adapt P31: 4.14 lacks pmd_leaf; the kernel image is 2MB
     * section-mapped so the pte level never exists for
     * sys_call_table — without this the walk fails -ENOENT
     * (p2abs9: "failed to patch kernel address ...: -2"). */
    if (pmd_sect(*pmd)) {
        return __pmd_to_phys(*pmd) + ((addr & ~PMD_MASK));
    }
#endif

    if (pmd_none(*pmd) || pmd_bad(*pmd))
        goto fail;

    pte = pte_offset_kernel(pmd, addr);
    if (!pte)
        goto fail;
    if (!pte_present(*pte))
        goto fail;

    return __pte_to_phys(*pte) + ((addr & ~PAGE_MASK));

fail:
    *err = -ENOENT;
    return 0;
}

// This function appears in 5.14:
// https://github.com/torvalds/linux/commit/fade9c2c6ee2baea7df8e6059b3f143c681e5ce4#diff-fc9ef24572e183c6c049b5ae8029762159787f8669d909452bdf40db748f94a7L52
// https://github.com/torvalds/linux/commit/814b186079cd54d3fe3b6b8ab539cbd44705ef9d#diff-fc9ef24572e183c6c049b5ae8029762159787f8669d909452bdf40db748f94a7R53
// However, it's backport to android13-5.10 but not to android12-5.10.
// https://cs.android.com/android/_/android/kernel/common/+/6d9f07d8f1ffc310a6877153fe882f35ae380799
// So we need to grep kernel source code to detect which one to use.
#if KSU_NEW_DCACHE_FLUSH
#define ksu_flush_dcache(start, sz)                                                                                    \
    ({                                                                                                                 \
        unsigned long __start = (start);                                                                               \
        unsigned long __end = __start + (sz);                                                                          \
        dcache_clean_inval_poc(__start, __end);                                                                        \
    })
#define ksu_flush_icache(start, end) caches_clean_inval_pou(start, end)
#else
#define ksu_flush_dcache(start, sz) __flush_dcache_area((void *)start, sz)
#define ksu_flush_icache(start, end) __flush_icache_range(start, end)
#endif

struct patch_text_info {
    void *dst;
    void *src;
    size_t len;
    atomic_t cpu_count;
    int flags;
    /* y7s-adapt P44: phys derivation + readback diagnostics */
    unsigned long phy_raw;
    unsigned long phy;
    unsigned long map;
    unsigned long pre;
    unsigned long winpre;
    unsigned long winrb;
    unsigned long post;
    int alias;
};

// Implementation of arbitrary kernel address modification.
// We could certainly modify the PTE of the target address to make it writable,
// but this would violate the protection mechanisms of some vendor components
// (such as MTK's MKP, see ^1) at higher EL levels. Fortunately, the kernel's
// `aarch64_insn_write` function works fine, which I believe is achieved by
// modifying memory using fixmaps (MKP's kernel module reports the fixmap address
// to its hypervisor, which might be used to determine whether such memory
// modification is "normal" kernel behavior, see ^1). However, we cannot use the
// `aarch64_insn_write` function directly. First, it can only write 4 bytes
// at a time. Secondly, there's a bug in modifying the kernel's rodata (in our
// case, syscall table). The `patch_map` function uses `vmalloc_to_page` to
// obtain the target's physical address, but `vmalloc_to_page` doesn't handle
// huge page mapping correctly (before version 5.13, see ^2).
// Therefore, we need to obtain the target's physical address and use `fixmap` to
// map and poke it manually. Currently, no patch_lock is held, since I think it's
// not a big problem because we are in stop_machine.
// ^1: https://github.com/NothingOSS/android_kernel_device_modules_6.1_nothing_mt6878/blob/957dac185efe46cbf6336b0fff9516d84c8cd78f/drivers/misc/mediatek/mkp/mkp_main.c#L29
// ^2: https://github.com/torvalds/linux/commit/c0eb315ad9719e41ce44708455cc69df7ac9f3f8
// Runs under stop_machine; propagate errors without console output.
static int ksu_patch_text_nosync(void *dst, void *src, size_t len, int flags,
                                  struct patch_text_info *dbg)
{
    unsigned long p = (unsigned long)dst;
    unsigned long phy_raw = 0, phy = 0, page = 0, off = 0, pre = 0, winpre = 0;
    void *map;
    int ret;

    int phy_err;
    phy_raw = phys_from_virt(p, &phy_err);
    if (phy_err) {
        ret = phy_err;
        goto err;
    }

    /* y7s-adapt P44: 属性位(AF|SH|AP|AttrIndx 在 [11:0])必须掩掉，
     * 页内偏移取自目标地址本身——否则 set_fixmap_offset 把属性位
     * 当偏移，poke 落到目标后 ~0x7xx 字节（同页内，不 fault）。 */
    page = phy_raw & PAGE_MASK;
    off = p & (PAGE_SIZE - 1);
    if (!page || off + len > PAGE_SIZE) {
        ret = -EINVAL;
        goto err;
    }
    phy = page + off;
    dbg->phy_raw = phy_raw;
    dbg->phy = phy;

    map = set_fixmap_offset(FIX_TEXT_POKE0, phy);
    dbg->map = (unsigned long)map;

    /* 别名自检：一律走 probe_kernel_read（带异常表）——stop_machine
     * 内其余 CPU 正在自旋，raw ldr 一旦 fault 就不能走慢速缺页路径，
     * 实测两次 insmod 都是静默重启（无 panic 文本、pstore 无新记录）
     * = 挂死在 stop_machine，不是普通 oops。窗口读失败按 alias=2 报错。 */
    pre = 0;
    winpre = 0;
    dbg->pre = 0;
    dbg->alias = -1;
    if (len >= sizeof(unsigned long)) {
        dbg->alias = 2;
        if (!probe_kernel_read(&pre, dst, sizeof(pre)) &&
            !probe_kernel_read(&winpre, map, sizeof(winpre))) {
            dbg->pre = pre;
            dbg->winpre = winpre;
            dbg->alias = (winpre == pre) ? 1 : 0;
        }
    }
    if (dbg->alias == 0 || dbg->alias == 2) {
        clear_fixmap(FIX_TEXT_POKE0);
        ret = (dbg->alias == 0) ? -EIO : -EFAULT;
        goto err;
    }

    ret = (int)copy_to_kernel_nofault(map, src, len);

    if (len >= sizeof(unsigned long)) {
        dbg->winrb = 0;
        dbg->post = 0;
        probe_kernel_read(&dbg->winrb, map, sizeof(dbg->winrb));
        probe_kernel_read(&dbg->post, dst, sizeof(dbg->post));
    }

    clear_fixmap(FIX_TEXT_POKE0);

    if (!ret) {
        if (flags & KSU_PATCH_TEXT_FLUSH_ICACHE)
            ksu_flush_icache((uintptr_t)dst, (uintptr_t)dst + len);
        if (flags & KSU_PATCH_TEXT_FLUSH_DCACHE)
            ksu_flush_dcache(dst, len);
    }

err:
    return ret;
}

static int ksu_patch_text_cb(void *arg)
{
    struct patch_text_info *pp = arg;
    void *dst = pp->dst, *src = pp->src;
    size_t len = pp->len;
    int flags = pp->flags;

    int ret = 0;

    /* The last CPU becomes master */
    if (atomic_inc_return(&pp->cpu_count) == num_online_cpus()) {
        ret = ksu_patch_text_nosync(dst, src, len, flags, pp);
        /* Notify other processors with an additional increment. */
        atomic_inc(&pp->cpu_count);
    } else {
        while (atomic_read(&pp->cpu_count) <= num_online_cpus())
            cpu_relax();
        isb();
    }

    return ret;
}

int ksu_patch_text(void *dst, void *src, size_t len, int flags)
{
    int ret;
    struct patch_text_info info = {
        .dst = dst,
        .src = src,
        .len = len,
        .cpu_count = ATOMIC_INIT(0),
        .flags = flags,
    };

    ret = stop_machine(ksu_patch_text_cb, &info, cpu_online_mask);
    pr_info("y7s P44: dst=0x%lx len=%zu phys_raw=0x%lx phys=0x%lx map=0x%lx\n",
            (unsigned long)dst, len, info.phy_raw, info.phy, info.map);
    pr_info("y7s P44: alias=%d pre=0x%lx winpre=0x%lx winrb=0x%lx post=0x%lx ret=%d\n",
            info.alias, info.pre, info.winpre, info.winrb, info.post, ret);
    if (ret)
        pr_err("failed to patch kernel address 0x%lx: %d\n", (unsigned long)dst, ret);
    return ret;
}

/*
 * Scan the memory region [start, start+size) for a BL instruction whose
 * branch target equals `target`.  Returns the address of the first matching
 * instruction, or NULL if none is found.
 *
 * AArch64 BL encoding: bits[31:26] = 0b100101, bits[25:0] = imm26.
 * Branch target = PC + SignExtend(imm26, 26) * 4.
 */
void *scan_call_to(void *start, size_t size, void *target)
{
    const uint32_t *insn = (const uint32_t *)start;
    size_t count = size / sizeof(uint32_t);
    size_t i;

    for (i = 0; i < count; i++) {
        int32_t imm26;
        void *branch_target;

        /* Check BL opcode: bits[31:26] == 0b100101 */
        if ((insn[i] & 0xFC000000U) != 0x94000000U)
            continue;

        /* Sign-extend the 26-bit immediate to 32 bits */
        imm26 = (int32_t)((insn[i] & 0x03FFFFFFU) << 6) >> 6;

        /* Branch target = PC + imm26 * 4 */
        branch_target = (void *)((uintptr_t)(&insn[i]) + ((int64_t)imm26 << 2));

        if (branch_target == target)
            return (void *)&insn[i];
    }

    return NULL;
}

#endif /* __aarch64__ */
