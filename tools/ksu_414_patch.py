#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""ksu_414_patch.py — 把 refs/KernelSU-main/kernel 的拷贝树改成 y7s 4.14.186 可编译形态。

用法（Git Bash）:
  python tools/ksu_414_patch.py <拷贝树>   # 例: python tools/ksu_414_patch.py build/ksu-src

前提：<拷贝树> 是 refs/KernelSU-main/kernel 的新拷贝（脚本不动 refs/ 原件）。
每条补丁 fail-loud：找不到锚文本立即退出，防止半补丁状态静默通过。

补丁内容（全部是"编译期"补丁；运行期行为差异单列）：
  P1 Kbuild           : obj-$(CONFIG_KSU) → obj-m（绕过 Kconfig 的 KPROBES 门禁：
                        out-of-tree 构建根本不评估 KSU 的 Kconfig，CONFIG_KSU 在
                        donor .config 里不存在，obj- 会静默编出空模块）
  P2 core/init.c      : MODULE_IMPORT_NS 是 5.4+ 的宏，4.14 直接编译错误 → 版本守卫
  P3 patch_memory.c   : arm64 4.14 无 p4d 层（p4d_t/p4d_offset 是 4.17+）→ 折叠到 pgd；
                        copy_to_kernel_nofault 是 5.8+ → probe_kernel_write
  P4 selinux/selinux.c: selinux_state 结构是 4.19+；4.14 是全局 int selinux_enforcing
                        （数据符号，koreloc 地址硬编码）→ 版本守卫 + koreloc
  P5 symbol_resolver.c: koreloc 硬编码回退表（本内核 CONFIG_KALLSYMS_ALL 未开，数据
                        符号在 kallsyms 里查不到）+ _text 求运行时 slide + 批量查找
                        的 koreloc 后置回退
  P6 syscall_hook_manager.c: KSU_NO_SYSCALL_TRACEPOINT 时 #undef
                        CONFIG_HAVE_SYSCALL_TRACEPOINTS——本内核
                        CONFIG_FTRACE_SYSCALLS 未开，trace_syscalls.o 不存在，
                        __tracepoint_sys_enter 未导出，模块装载会 unknown symbol。
                        （编译器本身编得过；这层是给"可装载骨架"用的运行期缺口隔离）
  P7 Kbuild 追加      : KSU_Y7S_NO_SYSCALL_TP=1 时给 ccflags 加 -DKSU_NO_SYSCALL_TRACEPOINT

运行期已知降级（不补、只记账，见 AGENTLOG）：
  - supercall/supercall.c 的 reboot kprobe、ksud_integration.c 的 input kprobe：
    CONFIG_KPROBES 未开 → register_kprobe 走 4.14 头文件的 -ENOSYS stub，优雅失败
  - module_blacklist 符号 4.14 不存在 → find_kernel_symbol_exact 回 0 → warn 放行
  - arch.h 的 __arm64_sys_* 名字 4.14 不存在（syscall wrapper 是 4.17+）→ 由
    koreloc 表的别名条目（__arm64_sys_ni_syscall → sys_ni_syscall）覆盖 ni 槽位
    查找；其余 __arm64_sys_* 引用点运行期 resolve 0，逐点优雅降级
"""

import os
import sys

FAILURES = []


def read_text(path):
    with open(path, 'rb') as f:
        raw = f.read()
    text = raw.decode('utf-8', errors='replace')
    crlf = '\r\n' in text
    return text.replace('\r\n', '\n'), crlf


def write_text(path, text, crlf):
    if crlf:
        text = text.replace('\n', '\r\n')
    with open(path, 'wb') as f:
        f.write(text.encode('utf-8'))


def patch_file(root, rel, old, new, tag, count=1):
    """在 root/rel 里把 old 替换为 new（要求恰好出现 count 次）。"""
    path = os.path.join(root, rel)
    if not os.path.exists(path):
        FAILURES.append('%s: 文件不存在 %s' % (tag, rel))
        return False
    text, crlf = read_text(path)
    n = text.count(old)
    if n != count:
        FAILURES.append('%s: 锚文本出现 %d 次（期望 %d）@ %s' % (tag, n, count, rel))
        return False
    write_text(path, text.replace(old, new), crlf)
    print('  [ok] %s (%d 处)' % (tag, count))
    return True


def append_file(root, rel, extra, tag):
    path = os.path.join(root, rel)
    text, crlf = read_text(path)
    if extra.strip() in text:
        print('  [skip] %s: 已打过' % tag)
        return True
    write_text(path, text + extra, crlf)
    print('  [ok] %s (追加)' % tag)
    return True


def do_p1_ksu_build_objm(root):
    return patch_file(
        root, 'Kbuild',
        'obj-$(CONFIG_KSU) += kernelsu.o',
        '# y7s-adapt: CONFIG_KSU 不在 donor .config 里（Kconfig 门禁 KPROBES&&EXT4_FS\n'
        '# 根本不会在 out-of-tree 构建时被评估），直接强制 obj-m 绕过。\n'
        'obj-m += kernelsu.o',
        'P1 Kbuild obj-m')


def do_p2_module_import_ns(root):
    old = ('#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)\n'
           'MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");\n'
           '#else\n'
           'MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);\n'
           '#endif\n')
    new = ('#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 4, 0)\n'
           '#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)\n'
           'MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");\n'
           '#else\n'
           'MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);\n'
           '#endif\n'
           '#else\n'
           '/* y7s-adapt: 4.14 无模块命名空间（MODULE_IMPORT_NS 是 5.4+ 宏） */\n'
           '#endif\n')
    return patch_file(root, 'core/init.c', old, new, 'P2 MODULE_IMPORT_NS 守卫')


P3_BLOCK = (
    '\n'
    '/* ---- y7s-adapt 4.14 compat (begin) ---- */\n'
    '#include <linux/version.h>\n'
    '#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 17, 0)\n'
    '/* arm64 4.14 没有独立 p4d 层。PGTABLE_LEVELS==4 时 pgtable-types.h 已自带\n'
    ' * asm-generic/5level-fixup.h（p4d_t/p4d_offset/p4d_none/p4d_bad 折叠宏全套），\n'
    ' * 只需把 asm/pgtable.h 引进来（本文件原本只被间接带到）。 */\n'
    '#include <asm/pgtable.h>\n'
    '#define __pte_to_phys(pte) (pte_val(pte) & PHYS_MASK)\n'
    '#define __flush_icache_range(start, end) flush_icache_range(start, end)\n'
    '#endif\n'
    '#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)\n'
    '/* copy_to_kernel_nofault 是 5.8+ 的名字，4.14 叫 probe_kernel_write。 */\n'
    '#define copy_to_kernel_nofault(dst, src, len) probe_kernel_write(dst, src, len)\n'
    '#endif\n'
    '/* set_fixmap_offset / clear_fixmap / FIX_TEXT_POKE0：4.14.186 的\n'
    ' * asm-generic/fixmap.h 与 arm64 fixmap.h 已全部提供，无需 shim。 */\n'
    '/* ---- y7s-adapt 4.14 compat (end) ---- */\n'
    '\n'
    '#ifdef __aarch64__\n')


def do_p3_patch_memory(root):
    return patch_file(
        root, 'hook/arm64/patch_memory.c',
        '#ifdef __aarch64__\n',
        P3_BLOCK,
        'P3 patch_memory 4.14 shim')


def do_p4_selinux(root):
    ok1 = patch_file(
        root, 'selinux/selinux.c',
        'void setenforce(bool enforce)\n'
        '{\n'
        '#ifdef CONFIG_SECURITY_SELINUX_DEVELOP\n'
        '    selinux_state.enforcing = enforce;\n'
        '#endif\n'
        '}',
        'void setenforce(bool enforce)\n'
        '{\n'
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 19, 0)\n'
        '#ifdef CONFIG_SECURITY_SELINUX_DEVELOP\n'
        '    selinux_state.enforcing = enforce;\n'
        '#endif\n'
        '#else\n'
        '    /* y7s-adapt P34: 本机 android-4.14 backport 是 struct selinux_state\n'
        '     * @0xffffff80097eebf8（ro_after_init，运行期存活），enforcing 是 bool 字节\n'
        '     * @state+1=0xffffff80097eebf9（avc_denied ldrb [x0,#1] 实证）。\n'
        '     * 旧值 0xffffff8009951f54 是 __initdata 引导副本（selinux_init 读取后\n'
        '     * free_initmem 释放→pte=0，见 dumps/p2abs11-pstore 窗口⑧崩溃）。 */\n'
        '    bool *pe = (bool *)ksu_koreloc_resolve("selinux_enforcing");\n'
        '    if (pe)\n'
        '        *pe = enforce;\n'
        '#endif\n'
        '}',
        'P4a setenforce 4.14 守卫')
    ok2 = patch_file(
        root, 'selinux/selinux.c',
        'bool getenforce(void)\n'
        '{\n'
        '#ifdef CONFIG_SECURITY_SELINUX_DISABLE\n'
        '    if (selinux_state.disabled) {\n'
        '        return false;\n'
        '    }\n'
        '#endif\n'
        '\n'
        '#ifdef CONFIG_SECURITY_SELINUX_DEVELOP\n'
        '    return selinux_state.enforcing;\n'
        '#else\n'
        '    return true;\n'
        '#endif\n'
        '}',
        'bool getenforce(void)\n'
        '{\n'
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 19, 0)\n'
        '#ifdef CONFIG_SECURITY_SELINUX_DISABLE\n'
        '    if (selinux_state.disabled) {\n'
        '        return false;\n'
        '    }\n'
        '#endif\n'
        '\n'
        '#ifdef CONFIG_SECURITY_SELINUX_DEVELOP\n'
        '    return selinux_state.enforcing;\n'
        '#else\n'
        '    return true;\n'
        '#endif\n'
        '#else\n'
        '    /* y7s-adapt P34: selinux_state.enforcing（bool 字节，koreloc）；读不到按 enforcing 处理 */\n'
        '    bool *pe = (bool *)ksu_koreloc_resolve("selinux_enforcing");\n'
        '    if (!pe)\n'
        '        return true;\n'
        '    return *pe;\n'
        '#endif\n'
        '}',
        'P4b getenforce 4.14 守卫')
    ok3 = patch_file(
        root, 'selinux/selinux.c',
        '#include "selinux.h"\n'
        '#include "linux/cred.h"\n',
        '#include "selinux.h"\n'
        '#include "linux/cred.h"\n'
        '#include "infra/symbol_resolver.h" // y7s-adapt: ksu_koreloc_resolve\n',
        'P4c selinux.c include')
    return ok1 and ok2 and ok3


P5_KORELOC_BLOCK = None  # (占位：实际表在 do_p5_symbol_resolver 内联)


def do_p5_symbol_resolver(root):
    ok1 = patch_file(
        root, 'infra/symbol_resolver.c',
        '    if (unlikely(module_name)) {\n'
        '        pr_warn("ignore symbol %s of module %s\\n", symbol_name, module_name);\n'
        '        return 0;\n'
        '    }\n'
        '    return addr;\n'
        '}',
        '    if (unlikely(module_name)) {\n'
        '        pr_warn("ignore symbol %s of module %s\\n", symbol_name, module_name);\n'
        '        return 0;\n'
        '    }\n'
        '    if (!addr) {\n'
        '        /* y7s-adapt: kallsyms 查不到（数据符号）时回退 koreloc 硬编码表。 */\n'
        '        return ksu_koreloc_resolve(symbol_name);\n'
        '    }\n'
        '    return addr;\n'
        '}',
        'P5a find_kernel_symbol_exact koreloc 回退')
    ok2 = patch_file(
        root, 'infra/symbol_resolver.c',
        '#include "infra/symbol_resolver.h"\n',
        '#include "infra/symbol_resolver.h"\n'
        '\n'
        '/* ---- y7s-adapt koreloc (begin) ---- */\n'
        'struct koreloc_entry {\n'
        '    const char *name;\n'
        '    unsigned long link_addr;\n'
        '};\n'
        'static const struct koreloc_entry koreloc_table[] = {\n'
        '    { "_text", 0xffffff8008080800UL },          /* slide 锚点（kallsyms 可查） */\n'
        '    { "sys_call_table", 0xffffff8009152000UL }, /* [0]=io_setup [48]=faccessat [56]=openat [63/64]=read/write */\n'
        '    { "compat_sys_call_table", 0xffffff8009155000UL },\n'
        '    { "sys_ni_syscall", 0xffffff80080e29b0UL },\n'
        '    { "__arm64_sys_ni_syscall", 0xffffff80080e29b0UL }, /* 4.14 无 __arm64_sys_ 包装名，映射同地址 */\n'
        '    { "init_task", 0xffffff8009dfbd40UL },     /* tasks 自指对 0xffffff8009dfc248 已核对 */\n'
        '    { "init_cred", 0xffffff8009e0bfb8UL },\n'
        '    { "selinux_enforcing", 0xffffff80097eebf9UL },      /* P34: selinux_state.enforcing bool@state+1；旧 0x9951f54=__initdata 副本已废 */\n'
        '    { "security_hook_heads", KSU_KORELOC_SECURITY_HOOK_HEADS },\n'
        '    /* { "security_hook_heads", …}：地址待 donor vmlinux 算出 offsetof(file_open)\n'
        '     * 后由构建脚本注入（见 scripts/ksu_build.sh 注释）。 */\n'
        '};\n'
        'static unsigned long koreloc_slide = 0;\n'
        'static bool koreloc_ready = false;\n'
        '\n'
        'unsigned long ksu_koreloc_resolve(const char *name)\n'
        '{\n'
        '    size_t i;\n'
        '    if (!name)\n'
        '        return 0;\n'
        '    for (i = 0; i < ARRAY_SIZE(koreloc_table); i++) {\n'
        '        if (strcmp(koreloc_table[i].name, name) == 0)\n'
        '            return koreloc_table[i].link_addr + (koreloc_ready ? koreloc_slide : 0);\n'
        '    }\n'
        '    return 0;\n'
        '}\n'
        'EXPORT_SYMBOL(ksu_koreloc_resolve);\n'
        '\n'
        '/* y7s-adapt P27: extern for the slide anchor (arm64 cacheflush) */\n'
        'extern void __flush_dcache_area(void *, size_t);\n'
        'static void __init koreloc_init(void)\n'
        '{\n'
        '    unsigned long rt = kallsyms_lookup_name("_text");\n'
        '    if (!rt) {\n'
        '        /* y7s-adapt P27: vendor kallsyms is PRUNED ("_text" absent).\n'
        '         * Fall back to __flush_dcache_area: static 0xffffff80080a3f00,\n'
        '         * present in the pruned kallsyms, AND one of the 19 und_abs\n'
        '         * pre-solidified imports - so even without kallsyms this\n'
        '         * module\'s relocated reference already carries the slide.\n'
        '         * slide-0 on a KASLR boot made koreloc resolve sys_call_table\n'
        '         * to unslid memory and the hook init jump into garbage\n'
        '         * (IABT, see dumps/pstore pstore-insmod4). */\n'
        '        unsigned long anchor = kallsyms_lookup_name("__flush_dcache_area");\n'
        '        if (!anchor)\n'
        '            anchor = (unsigned long)&__flush_dcache_area;\n'
        '        koreloc_slide = anchor - 0xffffff80080a3f00UL;\n'
        '        pr_info("koreloc: _text pruned from kallsyms, anchor slide = 0x%lx\\n", koreloc_slide);\n'
        '    } else {\n'
        '        koreloc_slide = rt - 0xffffff8008080800UL;\n'
        '    }\n'
        '    koreloc_ready = true;\n'
        '    pr_info("koreloc: slide = 0x%lx\\n", koreloc_slide);\n'
        '}\n'
        '/* ---- y7s-adapt koreloc (end) ---- */\n',
        'P5b koreloc 表实现')
    ok3 = patch_file(
        root, 'infra/symbol_resolver.c',
        'void __init ksu_init_symbol_resolver()\n'
        '{',
        'void __init ksu_init_symbol_resolver()\n'
        '{\n'
        '    koreloc_init(); /* y7s-adapt */',
        'P5c resolver init 挂 koreloc_init')
    ok4 = patch_file(
        root, 'infra/symbol_resolver.c',
        '    if (ret >= 0 && ctx->remaining) {\n'
        '#if !ALWAYS_HAVE_ON_EACH_SYMBOL\n'
        '        if (kallsyms_on_each_symbol_fn) {\n'
        '            ret = kallsyms_on_each_symbol_fn(ksu_batch_cb, ctx);\n'
        '        } else {',
        '    if (ret >= 0 && ctx->remaining) {\n'
        '#if !ALWAYS_HAVE_ON_EACH_SYMBOL\n'
        '        if (kallsyms_on_each_symbol_fn) {\n'
        '            ret = kallsyms_on_each_symbol_fn(ksu_batch_cb, ctx);\n'
        '            if (ret >= 0) {\n'
        '                /* y7s-adapt: kallsyms 走完后残余的（数据符号）回退 koreloc。 */\n'
        '                u32 k;\n'
        '                for (k = 0; k < ctx->count; k++) {\n'
        '                    if (!ctx->entries[k].addr) {\n'
        '                        ctx->entries[k].addr = ksu_koreloc_resolve(ctx->entries[k].name);\n'
        '                        if (ctx->entries[k].addr)\n'
        '                            ctx->remaining--;\n'
        '                    }\n'
        '                }\n'
        '                ret = 0;\n'
        '            }\n'
        '        } else {',
        'P5d 批量查找 koreloc 后置回退')
    ok5 = append_file(
        root, 'infra/symbol_resolver.h',
        '\n'
        '/* y7s-adapt: koreloc 硬编码回退（数据符号） */\n'
        'unsigned long ksu_koreloc_resolve(const char *name);\n',
        'P5e symbol_resolver.h 声明')
    return ok1 and ok2 and ok3 and ok4 and ok5


def do_p6_tracepoint_guard(root):
    ok1 = patch_file(
        root, 'hook/syscall_hook_manager.c',
        '#include "arch.h"\n',
        '#include "arch.h"\n'
        '\n'
        '/* y7s-adapt: 设备内核 CONFIG_FTRACE_SYSCALLS 未开，trace_syscalls.o 不存在，\n'
        ' * __tracepoint_sys_enter 无导出 → 模块装载必然 unknown symbol。\n'
        ' * KSU_NO_SYSCALL_TRACEPOINT（构建脚本注入）时把这层彻底摘掉。 */\n'
        '#ifdef KSU_NO_SYSCALL_TRACEPOINT\n'
        '#undef CONFIG_HAVE_SYSCALL_TRACEPOINTS\n'
        '#endif\n',
        'P6a syscall_hook_manager 守卫')
    ok2 = patch_file(
        root, 'Kbuild',
        'ccflags-y += -I$(KSU_KERNEL_DIR) -I$(KSU_KERNEL_DIR)/include\n',
        'ccflags-y += -I$(KSU_KERNEL_DIR) -I$(KSU_KERNEL_DIR)/include\n'
        '\n'
        '# y7s-adapt: KSU_Y7S_NO_SYSCALL_TP=1 → 摘掉 sys_enter tracepoint 依赖\n'
        '#（设备内核 FTRACE_SYSCALLS 未开，__tracepoint_sys_enter 未导出）\n'
        'ifeq ($(KSU_Y7S_NO_SYSCALL_TP),1)\n'
        'ccflags-y += -DKSU_NO_SYSCALL_TRACEPOINT\n'
        'endif\n'
        '# y7s-adapt: security_hook_heads 的 koreloc 静态地址（构建脚本算出后传入；\n'
        '# 未传时 0x0 → 模块运行期 lsm_hook 报 ENOENT 优雅降级）\n'
        'KSU_Y7S_KORELOC_SHH ?= 0x0\n'
        'ccflags-y += -DKSU_KORELOC_SECURITY_HOOK_HEADS=$(KSU_Y7S_KORELOC_SHH)\n',
        'P6b Kbuild 注入开关')
    return ok1 and ok2


def do_p8_minmax_pgtable(root):
    ok1 = patch_file(
        root, 'sulog/event.c',
        '#include <linux/minmax.h>\n',
        '#include <linux/kernel.h> /* y7s-adapt: 4.14 无独立 minmax.h，min/min_t 在 kernel.h */\n',
        'P8a sulog/event.c minmax.h → kernel.h')
    ok2 = patch_file(
        root, 'feature/sucompat.c',
        '#include <linux/pgtable.h>\n',
        '#include <asm/page.h> /* y7s-adapt: 4.14 无 linux/pgtable.h；本文件其实未用页表 */\n',
        'P8b sucompat.c pgtable.h → asm/page.h')
    return ok1 and ok2


def do_p10_syscall_fn_t(root):
    # aarch64 4.14 的 asm/syscall.h 没有 syscall_fn_t（4.17+ 才有）；x86/riscv 上游已自带
    old = ('#include <asm/syscall.h>\n'
           '\n'
           '#if defined(__x86_64__)\n'
           'typedef sys_call_ptr_t syscall_fn_t;\n'
           '#elif defined(__riscv)\n'
           'typedef long (*syscall_fn_t)(const struct pt_regs *);\n'
           '#endif\n')
    new = ('#include <asm/syscall.h>\n'
           '#include <linux/version.h> // y7s-adapt\n'
           '\n'
           '#if defined(__x86_64__)\n'
           'typedef sys_call_ptr_t syscall_fn_t;\n'
           '#elif defined(__aarch64__) && LINUX_VERSION_CODE < KERNEL_VERSION(4, 17, 0)\n'
           '/* y7s-adapt: arm64 4.14 无 syscall_fn_t（4.17+ 才有）。注意：4.14 表项 ABI 是\n'
           ' * 标量参数而非 pt_regs*；本类型仅用于编译期签名一致性，运行期表项补丁按\n'
           ' * 裸 8 字节指针写入（koreloc 基址 + patch_memory fixmap）。 */\n'
           'typedef long (*syscall_fn_t)(const struct pt_regs *);\n'
           '#elif defined(__riscv)\n'
           'typedef long (*syscall_fn_t)(const struct pt_regs *);\n'
           '#endif\n')
    return patch_file(root, 'hook/syscall_hook.h', old, new, 'P10 syscall_fn_t aarch64 4.14')


def write_new_file(root, rel, content, tag):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(content.encode('utf-8'))
    print('  [ok] %s (新文件 %s)' % (tag, rel))
    return True


COMPAT_HEADER = (
    '#ifndef __KSU_Y7S_COMPAT_H\n'
    '#define __KSU_Y7S_COMPAT_H\n'
    '#include <linux/version.h>\n'
    '/* y7s-adapt: mainline 4.14 没有的 android-common 宏统一在此补。\n'
    ' * 由 Kbuild 的 -include 全局注入（见 ksu_414_patch.py P11b）。 */\n'
    '#ifndef __nocfi\n'
    '#define __nocfi\n'
    '#endif\n'
    '/* strncpy_from_user_nofault 是 5.8+ 名字，4.14 叫 strncpy_from_unsafe */\n'
    '#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)\n'
    '#define strncpy_from_user_nofault(dst, src, count) strncpy_from_unsafe(dst, src, count)\n'
    '#endif\n'
    '#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 16, 0)\n'
    '/* __poll_t 是 4.16 引入；EPOLL*→POLL* 别名是 4.16 linux/poll.h 的原生做法\n'
    ' * （4.14 的 uapi eventpoll.h 反而不自洽：EPOLL_WAKEUP 用了 capable()）。 */\n'
    '#define __poll_t unsigned int\n'
    '#define EPOLLIN POLLIN\n'
    '#define EPOLLPRI POLLPRI\n'
    '#define EPOLLOUT POLLOUT\n'
    '#define EPOLLERR POLLERR\n'
    '#define EPOLLHUP POLLHUP\n'
    '#define EPOLLNVAL POLLNVAL\n'
    '#define EPOLLRDNORM POLLRDNORM\n'
    '#define EPOLLRDBAND POLLRDBAND\n'
    '#define EPOLLWRNORM POLLWRNORM\n'
    '#define EPOLLWRBAND POLLWRBAND\n'
    '#define EPOLLMSG POLLMSG\n'
    '#define EPOLLRDHUP POLLRDHUP\n'
    '#endif\n'
    '#ifndef struct_size\n'
    '/* struct_size 是 5.0 加入 overflow.h 的；4.14.186 的 overflow.h 没有 */\n'
    '#define struct_size(p, member, count) (sizeof(*(p)) + (count) * sizeof(*(p)->member))\n'
    '#endif\n'
    '#ifndef fallthrough\n'
    '/* fallthrough 关键字宏是 5.4+（compiler_attributes.h） */\n'
    '#define fallthrough do { } while (0) /* fall through */\n'
    '#endif\n'
    '#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 1, 0)\n'
    '/* strscpy_pad 是 5.1+；4.14 用 strlcpy + 手动清余量等价复刻 */\n'
    '#define strscpy_pad(dst, src, size) ({                                                \\\n'
    '    size_t __ss_len = strlcpy((dst), (src), (size));                                  \\\n'
    '    if (__ss_len < (size))                                                            \\\n'
    '        memset((char *)(dst) + __ss_len, 0, (size) - __ss_len);                       \\\n'
    '    __ss_len;                                                                         \\\n'
    '})\n'
    '#endif\n'
    '#ifndef kvcalloc\n'
    '/* kvcalloc 是 4.18+；kvzalloc 4.14 已有，语义等价（乘积为 0 也安全） */\n'
    '#define kvcalloc(n, size, flags) kvzalloc((size_t)(n) * (size), (flags))\n'
    '#endif\n'
    '#endif /* __KSU_Y7S_COMPAT_H */\n'
)


def do_p11_nocfi_compat(root):
    ok1 = write_new_file(root, 'include/ksu_y7s_compat.h', COMPAT_HEADER, 'P11a compat 头')
    ok2 = patch_file(
        root, 'Kbuild',
        "KSU_Y7S_KORELOC_SHH ?= 0x0\n"
        'ccflags-y += -DKSU_KORELOC_SECURITY_HOOK_HEADS=$(KSU_Y7S_KORELOC_SHH)\n',
        "KSU_Y7S_KORELOC_SHH ?= 0x0\n"
        'ccflags-y += -DKSU_KORELOC_SECURITY_HOOK_HEADS=$(KSU_Y7S_KORELOC_SHH)\n'
        '# y7s-adapt: 全局注入 4.14/mainline 缺失的 android-common 宏（__nocfi 等）\n'
        'ccflags-y += -include $(KSU_KERNEL_DIR)/include/ksu_y7s_compat.h\n',
        'P11b Kbuild -include 注入')
    ok3 = patch_file(
        root, 'hook/syscall_event_bridge.c',
        '#include "arch.h"\n',
        '#include <linux/uaccess.h> // y7s-adapt: 4.14 头文件不含间接带入\n'
        '#include "arch.h"\n',
        'P11c uaccess include')
    return ok1 and ok2 and ok3


def do_p12_lsm_list_layout(root):
    # mainline 4.14 的 security_hook_list/heads 是 list_head 版（hlist 是 4.17+ 改的）。
    # 链接指针都在偏移 0、hook 在 0x18，walk 本身"意外兼容"；只有手工挂新 entry 的
    # offset-路径和 unhook 需要按 list 语义改写。
    ok1 = patch_file(
        root, 'hook/lsm_hook.c',
        '                    selected_entry = &hook->list;\n'
        '                    hook->list.head = head;\n'
        '                    hook->list.list.next = NULL;\n'
        '                    hook->list.list.pprev = &head->first;\n'
        '                    hook->list.lsm = "ksu";\n',
        '                    selected_entry = &hook->list;\n'
        '#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 15, 0)\n'
        '                    /* y7s-adapt: 4.14 是 list_head 版 security_hook_list：\n'
        '                     * head 是 list_head*，链接字段是 next/prev。 */\n'
        '                    hook->list.head = (struct list_head *)head;\n'
        '                    hook->list.list.next = (struct list_head *)head;\n'
        '                    hook->list.list.prev = (struct list_head *)head;\n'
        '#else\n'
        '                    hook->list.head = head;\n'
        '                    hook->list.list.next = NULL;\n'
        '                    hook->list.list.pprev = &head->first;\n'
        '#endif\n'
        '                    hook->list.lsm = "ksu";\n',
        'P12a lsm_hook 挂载路径 list 版')
    ok2 = patch_file(
        root, 'hook/lsm_hook.c',
        '    if (hook->entry == &hook->list) {\n'
        '        slot = (void **)&hook->list.head->first;\n'
        '        pr_info("unhook patch head->first\\n");\n',
        '    if (hook->entry == &hook->list) {\n'
        '#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 15, 0)\n'
        '        slot = (void **)&hook->list.head->next; /* y7s-adapt: 4.14 list 版，first→next */\n'
        '#else\n'
        '        slot = (void **)&hook->list.head->first;\n'
        '#endif\n'
        '        pr_info("unhook patch head->first\\n");\n',
        'P12b lsm_hook unhook list 版')
    # strncpy_from_user_nofault 的 compat 定义已在 P11a 的 COMPAT_HEADER 里（勿重复加）
    return ok1 and ok2


def do_p13_anon_seccomp(root):
    # file_wrapper.c：<5.1 用 anon_inode_getfile（4.14 现成）；5.1-5.15 保留手写版
    ok1 = patch_file(
        root, 'infra/file_wrapper.c',
        '#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 16, 0)\n'
        '#define ksu_anon_inode_create_getfile_compat anon_inode_getfile_secure\n'
        '#else\n',
        '#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 16, 0)\n'
        '#define ksu_anon_inode_create_getfile_compat anon_inode_getfile_secure\n'
        '#elif LINUX_VERSION_CODE < KERNEL_VERSION(5, 1, 0)\n'
        '/* y7s-adapt: 4.14 无 alloc_file_pseudo(5.1+) / security_inode_init_security_anon\n'
        ' * (5.12+)，直接用 4.14 就有的 anon_inode_getfile：inode 是 S_PRIVATE（LSM\n'
        ' * 跳过），context_inode 的 SELinux 继承在 4.14 上不可用（降级为不继承）。 */\n'
        '#include <linux/anon_inodes.h>\n'
        'static struct file *ksu_anon_inode_create_getfile_compat(const char *name, const struct file_operations *fops,\n'
        '                                                         void *priv, int flags, const struct inode *context_inode)\n'
        '{\n'
        '    (void)context_inode;\n'
        '    return anon_inode_getfile(name, fops, priv, flags);\n'
        '}\n'
        '#else\n',
        'P13a file_wrapper <5.1 分支')
    # seccomp_cache.c：SECCOMP_ARCH_NATIVE_NR 是 5.14+ uapi；4.14 内核侧本就无
    # bitmap 缓存可写——空实现即忠实降级（setuid_hook 的两个调用点不受影响）
    ok2 = patch_file(
        root, 'infra/seccomp_cache.c',
        '#include "infra/seccomp_cache.h"\n',
        '#include "infra/seccomp_cache.h"\n'
        '\n'
        '#ifndef SECCOMP_ARCH_NATIVE_NR\n'
        '/* y7s-adapt: 4.14 的 uapi/linux/seccomp.h 没有 SECCOMP_ARCH_NATIVE_NR\n'
        ' * （5.14+ 才有），内核侧也不存在可写的 bitmap 缓存——空实现即忠实降级。 */\n'
        'void ksu_seccomp_clear_cache(struct seccomp_filter *filter, int nr)\n'
        '{\n'
        '    (void)filter;\n'
        '    (void)nr;\n'
        '}\n'
        'void ksu_seccomp_allow_cache(struct seccomp_filter *filter, int nr)\n'
        '{\n'
        '    (void)filter;\n'
        '    (void)nr;\n'
        '}\n'
        '#else\n',
        'P13b seccomp_cache 守卫开')
    ok3 = append_file(
        root, 'infra/seccomp_cache.c',
        '\n#endif /* !SECCOMP_ARCH_NATIVE_NR */\n',
        'P13c seccomp_cache 守卫闭')
    return ok1 and ok2 and ok3


def do_p14_fops_version_guards(root):
    ok1 = patch_file(
        root, 'infra/file_wrapper.c',
        '    p->ops.copy_file_range = fp->f_op->copy_file_range ? ksu_wrapper_copy_file_range : NULL;\n'
        '    p->ops.remap_file_range = fp->f_op->remap_file_range ? ksu_wrapper_remap_file_range : NULL;\n'
        '    p->ops.fadvise = fp->f_op->fadvise ? ksu_wrapper_fadvise : NULL;\n',
        '    p->ops.copy_file_range = fp->f_op->copy_file_range ? ksu_wrapper_copy_file_range : NULL;\n'
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 20, 0)\n'
        '    p->ops.remap_file_range = fp->f_op->remap_file_range ? ksu_wrapper_remap_file_range : NULL;\n'
        '#endif\n'
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 1, 0)\n'
        '    p->ops.fadvise = fp->f_op->fadvise ? ksu_wrapper_fadvise : NULL;\n'
        '#endif\n',
        'P14a fops 成员版本守卫')
    ok2 = patch_file(
        root, 'infra/file_wrapper.c',
        'void __init ksu_file_wrapper_init(void)\n'
        '{\n'
        '#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 16, 0)\n'
        '    static const struct file_operations tmp = { .owner = THIS_MODULE };\n',
        'void __init ksu_file_wrapper_init(void)\n'
        '{\n'
        '#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 1, 0)\n'
        '    /* y7s-adapt: 4.14 直接走内核 anon_inode_getfile（内核自管 anon_inode_mnt），无事可做 */\n'
        '#elif LINUX_VERSION_CODE < KERNEL_VERSION(5, 16, 0)\n'
        '    static const struct file_operations tmp = { .owner = THIS_MODULE };\n',
        'P14b file_wrapper_init <5.1 空实现')
    return ok1 and ok2


def do_p15_file_wrapper_member_guards(root):
    ok1 = patch_file(
        root, 'infra/file_wrapper.c',
        '#else\n'
        'static int ksu_wrapper_iopoll(struct kiocb *kiocb, bool spin)\n',
        '#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4, 20, 0)\n'
        'static int ksu_wrapper_iopoll(struct kiocb *kiocb, bool spin)\n',
        'P15a iopoll 旧版守卫（4.14 两个版本皆无）')
    ok2 = patch_file(
        root, 'infra/file_wrapper.c',
        'static loff_t ksu_wrapper_remap_file_range(struct file *file_in, loff_t pos_in, struct file *file_out, loff_t pos_out,\n',
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 20, 0) /* y7s-adapt: remap_file_range 4.20+ */\n'
        'static loff_t ksu_wrapper_remap_file_range(struct file *file_in, loff_t pos_in, struct file *file_out, loff_t pos_out,\n',
        'P15b remap 守卫开')
    ok3 = patch_file(
        root, 'infra/file_wrapper.c',
        '    }\n'
        '}\n'
        '\n'
        'static int ksu_wrapper_fadvise(struct file *fp, loff_t off1, loff_t off2, int flags)\n',
        '    }\n'
        '}\n'
        '#endif /* >=4.20 remap */\n'
        '\n'
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 1, 0) /* y7s-adapt: fadvise 5.1+ */\n'
        'static int ksu_wrapper_fadvise(struct file *fp, loff_t off1, loff_t off2, int flags)\n',
        'P15c fadvise 守卫开')
    ok4 = patch_file(
        root, 'infra/file_wrapper.c',
        '    return -EINVAL;\n'
        '}\n'
        '\n'
        'static void ksu_release_file_wrapper(struct ksu_file_wrapper *data);\n',
        '    return -EINVAL;\n'
        '}\n'
        '#endif /* >=5.1 fadvise */\n'
        '\n'
        'static void ksu_release_file_wrapper(struct ksu_file_wrapper *data);\n',
        'P15d fadvise 守卫闭')
    ok5 = patch_file(
        root, 'infra/file_wrapper.c',
        '    p->ops.write_iter = fp->f_op->write_iter ? ksu_wrapper_write_iter : NULL;\n'
        '    p->ops.iopoll = fp->f_op->iopoll ? ksu_wrapper_iopoll : NULL;\n',
        '    p->ops.write_iter = fp->f_op->write_iter ? ksu_wrapper_write_iter : NULL;\n'
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 20, 0)\n'
        '    p->ops.iopoll = fp->f_op->iopoll ? ksu_wrapper_iopoll : NULL;\n'
        '#endif\n',
        'P15e ops.iopoll 守卫')
    ok6 = patch_file(
        root, 'infra/file_wrapper.c',
        '#else\n'
        '    p->ops.mmap_supported_flags = fp->f_op->mmap_supported_flags;\n'
        '#endif\n',
        '#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4, 20, 0)\n'
        '    p->ops.mmap_supported_flags = fp->f_op->mmap_supported_flags;\n'
        '#endif\n',
        'P15f mmap_supported_flags 守卫')
    return ok1 and ok2 and ok3 and ok4 and ok5 and ok6


def do_p16_su_mount_ns_degrade(root):
    ok1 = patch_file(
        root, 'infra/su_mount_ns.c',
        '#include <linux/dcache.h>\n',
        '#include <linux/version.h>\n'
        '#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 2, 0)\n'
        '/* y7s-adapt: 4.14 无新 mount API（fsopen/fsmount/uapi linux/mount.h/\n'
        ' * path_mount 皆 5.2+），每 app 挂载命名空间特性整体降级为空实现。\n'
        ' * 降级后果记 AGENTLOG 缺口清单：umount 隔离不生效，仅影响 root profile 的\n'
        ' * ns 隔离项，不影响 su 授权本身。 */\n'
        '#include <linux/printk.h>\n'
        '#include "infra/su_mount_ns.h"\n'
        'void setup_mount_ns(int32_t ns_mode)\n'
        '{\n'
        '    static bool warned;\n'
        '    if (!warned) {\n'
        '        pr_warn("ksu: setup_mount_ns(%d) degraded: no new mount API on 4.14\\n", ns_mode);\n'
        '        warned = true;\n'
        '    }\n'
        '}\n'
        '#else /* >=5.2 */\n'
        '#include <linux/dcache.h>\n',
        'P16a su_mount_ns <5.2 降级体')
    ok2 = append_file(
        root, 'infra/su_mount_ns.c',
        '\n#endif /* y7s-adapt <5.2 guard */\n',
        'P16b su_mount_ns 守卫闭')
    return ok1 and ok2


def do_p17_pkg_observer_fsnotify(root):
    ok1 = patch_file(
        root, 'manager/pkg_observer.c',
        '            if (!task_work_add(current, cb, TWA_RESUME))\n',
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)\n'
        '            if (!task_work_add(current, cb, TWA_RESUME))\n'
        '#else\n'
        '            /* y7s-adapt: 4.14 的 task_work_add 第三参是 bool notify */\n'
        '            if (!task_work_add(current, cb, true))\n'
        '#endif\n',
        'P17a task_work_add 版本分支')
    ok2 = patch_file(
        root, 'manager/pkg_observer.c',
        'static int ksu_handle_inode_event(struct fsnotify_mark *mark, u32 mask, struct inode *inode, struct inode *dir,\n',
        '#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)\n'
        '/* y7s-adapt: 4.14 的 fsnotify_ops 是 handle_event（5.9 才改成 handle_inode_event）。\n'
        ' * 目录 inode mark 上，create/move 事件直接带 file_name 字符串。 */\n'
        'static int ksu_handle_event(struct fsnotify_group *group, struct inode *inode,\n'
        '                            struct fsnotify_mark *inode_mark, struct fsnotify_mark *vfsmount_mark,\n'
        '                            u32 mask, const void *data, int data_type,\n'
        '                            const unsigned char *file_name, u32 cookie,\n'
        '                            struct fsnotify_iter_info *iter_info)\n'
        '{\n'
        '    (void)group;\n'
        '    (void)inode;\n'
        '    (void)inode_mark;\n'
        '    (void)vfsmount_mark;\n'
        '    (void)data;\n'
        '    (void)data_type;\n'
        '    (void)cookie;\n'
        '    (void)iter_info;\n'
        '    if (!file_name)\n'
        '        return 0;\n'
        '    if (mask & FS_ISDIR)\n'
        '        return 0;\n'
        '    if (!strcmp((const char *)file_name, "packages.list")) {\n'
        '        pr_info("packages.list detected: %d\\n", mask);\n'
        '        ksu_defer_track_throne();\n'
        '    }\n'
        '    return 0;\n'
        '}\n'
        '\n'
        'static const struct fsnotify_ops ksu_ops = {\n'
        '    .handle_event = ksu_handle_event,\n'
        '};\n'
        '\n'
        '#else /* >=5.9 */\n'
        'static int ksu_handle_inode_event(struct fsnotify_mark *mark, u32 mask, struct inode *inode, struct inode *dir,\n',
        'P17b 4.14 handle_event 版')
    ok3 = patch_file(
        root, 'manager/pkg_observer.c',
        'static const struct fsnotify_ops ksu_ops = {\n'
        '    .handle_inode_event = ksu_handle_inode_event,\n'
        '};\n',
        'static const struct fsnotify_ops ksu_ops = {\n'
        '    .handle_inode_event = ksu_handle_inode_event,\n'
        '};\n'
        '\n'
        '#endif /* y7s-adapt fsnotify <5.9 guard */\n',
        'P17c 守卫闭合')
    ok4 = patch_file(
        root, 'manager/pkg_observer.c',
        '    if (fsnotify_add_inode_mark(m, inode, 0)) {\n',
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)\n'
        '    if (fsnotify_add_inode_mark(m, inode, 0)) {\n'
        '#else\n'
        '    /* y7s-adapt: 4.14 叫 fsnotify_add_mark(mark, inode, mnt, allow_dups) */\n'
        '    if (fsnotify_add_mark(m, inode, NULL, 0)) {\n'
        '#endif\n',
        'P17d add_mark 版本分支')
    # strcmp 需要 string.h；klog.h 大概率已带，但显式补
    ok5 = patch_file(
        root, 'manager/pkg_observer.c',
        '#include <linux/task_work.h>\n',
        '#include <linux/task_work.h>\n'
        '#include <linux/string.h> // y7s-adapt: strcmp for 4.14 handler\n',
        'P17e string.h include')
    return ok1 and ok2 and ok3 and ok4 and ok5


def do_p18_policy_guards(root):
    ok1 = patch_file(
        root, 'policy/app_profile.c',
        '    atomic_set(&current->seccomp.filter_count, 0);\n',
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 5, 0)\n'
        '    atomic_set(&current->seccomp.filter_count, 0);\n'
        '#else\n'
        '    /* y7s-adapt: 4.14 的 struct seccomp 只有 mode/filter，无 filter_count */\n'
        '#endif\n',
        'P18a filter_count 守卫')
    ok2 = patch_file(
        root, 'policy/allowlist.c',
        '    if (task_work_add(tsk, cb, TWA_RESUME)) {\n',
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)\n'
        '    if (task_work_add(tsk, cb, TWA_RESUME)) {\n'
        '#else\n'
        '    /* y7s-adapt: 4.14 的 task_work_add 第三参是 bool notify */\n'
        '    if (task_work_add(tsk, cb, true)) {\n'
        '#endif\n',
        'P18b allowlist task_work 守卫')
    ok3 = patch_file(
        root, 'policy/allowlist.c',
        '#include "infra/su_mount_ns.h"\n',
        '#include <linux/sched/task.h> // y7s-adapt: put_task_struct\n'
        '#include "infra/su_mount_ns.h"\n',
        'P18c allowlist sched/task.h')
    return ok1 and ok2 and ok3


def do_p19_selinux_inode_and_nofault(root):
    ok1 = patch_file(
        root, 'selinux/inode.c',
        '#else\n'
        '    return selinux_inode(inode);\n'
        '#endif\n'
        '}\n'
        '\n'
        'struct superblock_security_struct *ksu_selinux_superblock(const struct super_block *sb)\n',
        '#elif LINUX_VERSION_CODE < KERNEL_VERSION(5, 13, 0)\n'
        '    /* y7s-adapt: 4.14 无 LSM blob——inode->i_security 直接就是\n'
        '     * struct inode_security_struct*（编译吃的是 donor 的 objsec.h，\n'
        '     * 布局=设备布局；见 Kbuild 的 -I$(srctree)/security/selinux/include） */\n'
        '    return (struct inode_security_struct *)inode->i_security;\n'
        '#else\n'
        '    return selinux_inode(inode);\n'
        '#endif\n'
        '}\n'
        '\n'
        'struct superblock_security_struct *ksu_selinux_superblock(const struct super_block *sb)\n',
        'P19a ksu_selinux_inode 4.14 分支')
    ok2 = patch_file(
        root, 'include/ksu_y7s_compat.h',
        '/* strncpy_from_user_nofault 是 5.8+ 名字，4.14 叫 strncpy_from_unsafe */\n'
        '#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)\n'
        '#define strncpy_from_user_nofault(dst, src, count) strncpy_from_unsafe(dst, src, count)\n'
        '#endif\n',
        '/* strncpy_from_user_nofault 是 5.8+ 名字，4.14 叫 strncpy_from_unsafe。\n'
        ' * 注意：copy_{from,to}_user_nofault 映射到 probe_kernel_{read,write} 在\n'
        ' * ARM64_PAN 下读用户地址会 -EFAULT（不崩）——但唯一调用点在 kprobe\n'
        ' * handler 里，本内核 KPROBES 关闭，路径已死，映射安全。 */\n'
        '#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)\n'
        '#define strncpy_from_user_nofault(dst, src, count) strncpy_from_unsafe(dst, src, count)\n'
        '#define copy_from_user_nofault(dst, src, size) probe_kernel_read(dst, src, size)\n'
        '#define copy_to_user_nofault(dst, src, size) probe_kernel_write(dst, src, size)\n'
        '#endif\n',
        'P19b nofault 家族 compat')
    ok3 = patch_file(
        root, 'selinux/selinux.h',
        '#include <linux/types.h>\n'
        '#include <linux/version.h>\n'
        '#include <linux/cred.h>\n',
        '#include <linux/types.h>\n'
        '#include <linux/version.h>\n'
        '#include <linux/cred.h>\n'
        '#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 5, 0)\n'
        '/* y7s-adapt: selinux_cred() 是 5.5+ 的内核助手；4.14 无 LSM blob，\n'
        ' * cred->security 直接就是 struct task_security_struct*。\n'
        ' * objsec.h 走 Kbuild 的 -I$(srctree)/security/selinux/include（donor 4.14 版）。 */\n'
        '#include <objsec.h>\n'
        'static inline struct task_security_struct *selinux_cred(const struct cred *cred)\n'
        '{\n'
        '    return (struct task_security_struct *)cred->security;\n'
        '}\n'
        '#endif\n',
        'P19c selinux_cred 4.14 内联')
    return ok1 and ok2 and ok3


def do_p20_sepolicy_triad_degrade(root):
    """sepolicy.c + rules.c + selinux_hide.c 三件套是 5.13+ 的 policydb 手术引擎
    （struct selinux_policy / flex_array→数组后的字段名 / *_with_policy API 全是
    5.13+ 形态）。P1 拍板：4.14 整体降级为 no-op，功能影响记 AGENTLOG 缺口清单
    （无 ksu 域注入、无 live policy 改写、无 SELinux 状态隐藏）；P2 做 4.14 适配。"""
    ok1 = patch_file(
        root, 'selinux/sepolicy.c',
        '#include "ss/symtab.h"\n',
        '#include "ss/symtab.h"\n'
        '\n'
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 13, 0) /* y7s-adapt: 见 do_p20 注释 */\n',
        'P20a sepolicy 守卫开')
    ok2 = append_file(
        root, 'selinux/sepolicy.c',
        '\n#else\n'
        '/* y7s-adapt: 4.14 无 struct selinux_policy/policydb 5.x 形态，sepolicy 引擎降级。\n'
        ' * 外部调用方（rules.c/selinux_hide.c）已同步守卫，无需 stub。 */\n'
        '#endif\n',
        'P20b sepolicy 守卫闭')
    ok3 = patch_file(
        root, 'selinux/rules.c',
        '#include "xfrm.h"\n'
        '\n'
        'struct selinux_policy *backup_sepolicy;\n',
        '#include "xfrm.h"\n'
        '\n'
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 13, 0) /* y7s-adapt: 见 do_p20 注释 */\n'
        'struct selinux_policy *backup_sepolicy;\n',
        'P20c rules 守卫开')
    ok4 = append_file(
        root, 'selinux/rules.c',
        '\n#else\n'
        '/* y7s-adapt: 4.14 降级：不做 live policy 注入。后果（AGENTLOG 记账）：\n'
        ' * u:r:ksu:s0 域不存在，transive_to_domain 对 ksu 域会失败——P2 需把\n'
        ' * KERNEL_SU_CONTEXT 回退到设备已有的 u:r:su:s0 或做 4.14 policydb 适配。 */\n'
        'void apply_kernelsu_rules()\n'
        '{\n'
        '    static bool warned;\n'
        '    if (!warned) {\n'
        '        pr_warn("ksu: apply_kernelsu_rules degraded on 4.14 (no sepolicy engine)\\n");\n'
        '        warned = true;\n'
        '    }\n'
        '}\n'
        'int handle_sepolicy(void __user *user_data, u64 data_len)\n'
        '{\n'
        '    (void)user_data;\n'
        '    (void)data_len;\n'
        '    return -ENOSYS;\n'
        '}\n'
        '#endif\n',
        'P20d rules 降级 stub')
    ok5 = patch_file(
        root, 'feature/selinux_hide.c',
        '#include "policy/feature.h"\n'
        '#include "hook/lsm_hook.h"\n',
        '#include "policy/feature.h"\n'
        '#include "hook/lsm_hook.h"\n'
        '\n'
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 13, 0) /* y7s-adapt: 见 do_p20 注释 */\n',
        'P20e selinux_hide 守卫开')
    ok6 = append_file(
        root, 'feature/selinux_hide.c',
        '\n#else\n'
        '/* y7s-adapt: 4.14 降级 stub：SELinux 状态隐藏不可用（policydb 5.x 手术） */\n'
        'void ksu_selinux_hide_init()\n'
        '{\n'
        '}\n'
        'void ksu_selinux_hide_exit()\n'
        '{\n'
        '}\n'
        'void ksu_selinux_hide_drop_backup_if_unused()\n'
        '{\n'
        '}\n'
        'void ksu_selinux_hide_handle_second_stage()\n'
        '{\n'
        '}\n'
        'void ksu_selinux_hide_handle_post_fs_data()\n'
        '{\n'
        '}\n'
        '#endif\n',
        'P20f selinux_hide 降级 stub')
    return ok1 and ok2 and ok3 and ok4 and ok5 and ok6


def do_p21_supercall_twa(root):
    return patch_file(
        root, 'supercall/supercall.c',
        '        if (task_work_add(current, &tw->cb, TWA_RESUME)) {\n',
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)\n'
        '        if (task_work_add(current, &tw->cb, TWA_RESUME)) {\n'
        '#else\n'
        '        /* y7s-adapt: 4.14 的 task_work_add 第三参是 bool notify */\n'
        '        if (task_work_add(current, &tw->cb, true)) {\n'
        '#endif\n',
        'P21a supercall task_work 守卫')


def do_p22_lsm_guard(root):
    # lsm_hook.c 的 walk 对 4.14 list 版 security_hook_list 有 container_of 真
    # 类型失配（hlist_for_each_entry 期望 hlist_node，实际 list_head），clang 外联
    # 成 __compiletime_assert_72/74/76 未定义引用。<4.15 整体降级两函数。
    # 副作用（AGENTLOG 记账）：LSM 动态挂接不可用——但 KSU 本内核走 syscall 表
    # 直改后端（无 KPROBES），lsm_hook 是备份通道，P1 不依赖。
    ok1 = patch_file(
        root, 'hook/lsm_hook.c',
        'int ksu_lsm_hook(struct ksu_lsm_hook *hook)\n'
        '{\n'
        '    int ret = 0;\n',
        'int ksu_lsm_hook(struct ksu_lsm_hook *hook)\n'
        '{\n'
        '    int ret = 0;\n'
        '#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 15, 0)\n'
        '    /* y7s-adapt: 4.14 是 list_head 版 security_hook_heads，hlist walk\n'
        '     * 的 container_of 类型失配，整体降级为 stub（走 syscall 表后端）。 */\n'
        '    pr_warn_once("ksu: ksu_lsm_hook degraded on 4.14 (list security_hook_heads)\\n");\n'
        '    return -ENOSYS;\n'
        '}\n'
        '#else\n',
        'P22a ksu_lsm_hook <4.15 guard')
    ok2 = patch_file(
        root, 'hook/lsm_hook.c',
        'out_untrack:\n'
        '    ksu_lsm_hook_untrack(hook);\n'
        '\n'
        'out_unlock:\n'
        '    mutex_unlock(&ksu_lsm_hook_lock);\n'
        '    return ret;\n'
        '}\n',
        'out_untrack:\n'
        '    ksu_lsm_hook_untrack(hook);\n'
        '\n'
        'out_unlock:\n'
        '    mutex_unlock(&ksu_lsm_hook_lock);\n'
        '    return ret;\n'
        '}\n'
        '#endif /* y7s-adapt <4.15 guard */\n',
        'P22b ksu_lsm_hook guard close')
    ok3 = patch_file(
        root, 'hook/lsm_hook.c',
        'void ksu_lsm_unhook(struct ksu_lsm_hook *hook)\n'
        '{\n'
        '    void **slot;\n'
        '    mutex_lock(&ksu_lsm_hook_lock);\n',
        'void ksu_lsm_unhook(struct ksu_lsm_hook *hook)\n'
        '{\n'
        '#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 15, 0)\n'
        '    /* y7s-adapt: 见 ksu_lsm_hook 的降级注释 */\n'
        '    (void)hook;\n'
        '    return;\n'
        '}\n'
        '#else\n'
        '    void **slot;\n'
        '    mutex_lock(&ksu_lsm_hook_lock);\n',
        'P22c ksu_lsm_unhook guard')
    ok4 = patch_file(
        root, 'hook/lsm_hook.c',
        'hook->scall = NULL;\n'
        '#endif\n'
        '    mutex_unlock(&ksu_lsm_hook_lock);\n'
        '}\n',
        'hook->scall = NULL;\n'
        '#endif\n'
        '    mutex_unlock(&ksu_lsm_hook_lock);\n'
        '}\n'
        '#endif /* y7s-adapt <4.15 guard */\n',
        'P22d ksu_lsm_unhook guard close')
    return ok1 and ok2 and ok3 and ok4


def do_p23_close_fd(root):
    # 4.14 没有 __arm64_sys_close（4.17+ 的 syscall wrapper 宏产物），但有真
    # sys_close（fs/open.c EXPORT_SYMBOL）。util.h 已含 <linux/syscalls.h>。
    return patch_file(
        root, 'include/util.h',
        '#define ksu_close_fd(fd) ({ ksyscall(close, fd); })\n',
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 17, 0)\n'
        '#define ksu_close_fd(fd) ({ ksyscall(close, fd); })\n'
        '#else\n'
        '/* y7s-adapt: 4.14 ABI 是标量参数 sys_close（EXPORT_SYMBOL）。 */\n'
        '#define ksu_close_fd(fd) ({ sys_close(fd); })\n'
        '#endif\n',
        'P23 ksu_close_fd 4.14 sys_close')


def do_p24_umount(root):
    # path_umount 是 5.2+ 符号。ksu_umount_mnt <5.2 降级为 log。
    return patch_file(
        root, 'feature/kernel_umount.c',
        'extern int path_umount(struct path *path, int flags);\n'
        '\n'
        'static void ksu_umount_mnt(const char *mnt, struct path *path, int flags)\n'
        '{\n'
        '    int err = path_umount(path, flags);\n'
        '    if (err) {\n'
        '        pr_info("umount %s failed: %d\\n", mnt, err);\n'
        '    }\n'
        '}\n',
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0)\n'
        'extern int path_umount(struct path *path, int flags);\n'
        '\n'
        'static void ksu_umount_mnt(const char *mnt, struct path *path, int flags)\n'
        '{\n'
        '    int err = path_umount(path, flags);\n'
        '    if (err) {\n'
        '        pr_info("umount %s failed: %d\\n", mnt, err);\n'
        '    }\n'
        '}\n'
        '#else\n'
        'static void ksu_umount_mnt(const char *mnt, struct path *path, int flags)\n'
        '{\n'
        '    /* y7s-adapt: 4.14 无 path_umount（5.2+）——kernel umount 降级。 */\n'
        '    (void)path;\n'
        '    (void)flags;\n'
        '    pr_info("umount %s degraded (no path_umount on 4.14)\\n", mnt);\n'
        '}\n'
        '#endif\n',
        'P24 kernel_umount <5.2 降级')


def do_p25_seccomp(root):
    # seccomp_filter_release 是 5.x 符号；4.14 fake 未取引用，释放反而会
    # 动真实任务的 filter 引用计数——不释放更安全。
    return patch_file(
        root, 'policy/app_profile.c',
        '    seccomp_filter_release(fake);\n'
        '    kfree(fake);\n',
        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)\n'
        '    seccomp_filter_release(fake);\n'
        '#endif\n'
        '    kfree(fake);\n',
        'P25 app_profile seccomp_filter_release >=5.0 guard')


def do_p26_rcu_read_lock_shim(root):
    # vendor(MTK 4.14) 把 __rcu_read_lock 改成 always_inline（vmlinux 实测 801
    # 处内联 nesting++ 形状；无 out-of-line 本体、无导出、kallsyms 缺名），而
    # __rcu_read_unlock 仍是 out-of-line 且导出——不对称的 MTK 补丁产物。模块的
    # 13 个 __rcu_read_lock 引用若留 UND，装载器 find_symbol 必然 -ENOENT。
    # 解法：在模块内定义同语义函数（nesting@task+0x4A8，取自 vendor
    # __rcu_read_unlock 反编译同字段），UND 变内部定义，装载器不再触碰。
    return append_file(
        root, 'infra/symbol_resolver.c',
        '\n'
        '/* y7s-adapt P26: vendor inlines __rcu_read_lock (no out-of-line body,\n'
        ' * no export, missing from kallsyms) while __rcu_read_unlock stays\n'
        ' * out-of-line and exported. Provide the identical semantics locally:\n'
        ' * nesting counter at task+0x4A8, the same field the vendor\n'
        ' * __rcu_read_unlock decompile decrements. */\n'
        'void __rcu_read_lock(void)\n'
        '{\n'
        '    int *nesting = (int *)((char *)current + 0x4A8);\n'
        '    (*nesting)++;\n'
        '}\n',
        'P26 __rcu_read_lock 本地实现')


def do_p30_pgd_offset_fix(root):
    # y7s-adapt P30: 设备 mm_struct 比 donor 多 8 字节（镜像铁证：donor init_mm
    # {mm_users=2,mm_count=1}@+0x48 vs 设备@+0x50），donor 头编译出的 pgd@+0x40
    # 在设备上读到 0 字段 → ksu_patch_text_cb NULL deref（p2abs7 pstore，窗⑤）。
    # 设备 pgd@+0x48 实机验证：*(init_mm+0x48+slide)=swapper_pg_dir runtime
    # （页对齐镜像数据指针，RO 保护——写 +0x20 即 ESR 9600004f，dumps/p2rd1-pstore）。
    # PGDIR_SHIFT=30/PTRS_PER_PGD=512（VA_BITS=39，与设备 pstore "39-bit VAs" 一致）。
    ok = patch_file(
        root, 'hook/arm64/patch_memory.c',
        '    struct mm_struct *mm = &init_mm;\n'
        '    pgd_t *pgd;\n',
        '    /* y7s-adapt P30: device mm_struct is +8B vs donor headers (donor\n'
        '     * mm_users/mm_count @+0x48, device @+0x50 — init_mm image bytes).\n'
        '     * Device pgd @+0x48, not donor +0x40. Verified live: *(init_mm\n'
        '     * +0x48+slide) = swapper_pg_dir runtime (RO-protected, write at\n'
        '     * +0x20 faults ESR 9600004f, dumps/p2rd1-pstore). PGDIR_SHIFT=30 /\n'
        '     * PTRS_PER_PGD=512 per VA_BITS=39 (device pstore "39-bit VAs"). */\n'
        '    pgd_t *pgd;\n',
        'P30 mm 声明替换')
    ok = patch_file(
        root, 'hook/arm64/patch_memory.c',
        '    pgd = pgd_offset(mm, addr);\n',
        '    /* y7s-adapt P37: 必须解引用 —— *(init_mm+0x48) 才是 swapper_pg_dir。\n'
        '     * P30 首版漏了 deref，把字段地址当 pgd 数组基址 → 读 init_mm 内部\n'
        '     * 垃圾 → pgd_none → -ENOENT(-2)，syscall 表 patch 从未成功过\n'
        '     * ("failed to patch kernel address ...: -2" 三个 boot 实证)。 */\n'
        '    pgd = *(pgd_t **)((char *)&init_mm + 0x48) + ((addr >> 30) & 0x1FF);\n',
        'P30+P37 pgd 基址 deref 修正') and ok
    return ok


def do_p31_pmd_sect_walk(root):
    # y7s-adapt P31: 4.14 没有 pmd_leaf；内核镜像是 2MB section 映射，
    # sys_call_table 所在页不存在 pte 层——没有 section 叶分支时游走
    # 在 pmd_bad 处 -ENOENT（p2abs9: "failed to patch kernel address ...: -2"）。
    ok = patch_file(
        root, 'hook/arm64/patch_memory.c',
        '#define __pte_to_phys(pte) (pte_val(pte) & PHYS_MASK)\n',
        '#define __pte_to_phys(pte) (pte_val(pte) & PHYS_MASK)\n'
        '#define __pmd_to_phys(pmd) (pmd_val(pmd) & PHYS_MASK)\n',
        'P31a __pmd_to_phys 定义')
    ok = patch_file(
        root, 'hook/arm64/patch_memory.c',
        '#if defined(pmd_leaf)\n'
        '    if (pmd_leaf(*pmd)) {\n'
        '        return __pmd_to_phys(*pmd) + ((addr & ~PMD_MASK));\n'
        '    }\n'
        '#endif\n',
        '#if defined(pmd_leaf)\n'
        '    if (pmd_leaf(*pmd)) {\n'
        '        return __pmd_to_phys(*pmd) + ((addr & ~PMD_MASK));\n'
        '    }\n'
        '#elif defined(pmd_sect)\n'
        '    /* y7s-adapt P31: 4.14 lacks pmd_leaf; the kernel image is 2MB\n'
        '     * section-mapped so the pte level never exists for\n'
        '     * sys_call_table — without this the walk fails -ENOENT\n'
        '     * (p2abs9: "failed to patch kernel address ...: -2"). */\n'
        '    if (pmd_sect(*pmd)) {\n'
        '        return __pmd_to_phys(*pmd) + ((addr & ~PMD_MASK));\n'
        '    }\n'
        '#endif\n',
        'P31b pmd_sect section 叶分支') and ok
    return ok


P33_SHA256_BLOCK = (
    '/* ---- y7s-adapt P33: self-contained SHA-256 (begin) ----\n'
    ' * Donor-header crypto API struct layouts mismatch the device kernel\n'
    ' * (post-digest tfm->__crt_alg turned LIST_POISON -> crypto_destroy_tfm\n'
    ' * -> module_put crash, dumps/p2abs10-pstore window 7). Zero-ABI\n'
    ' * implementation, no kernel crypto API. Host-verified against\n'
    ' * hashlib: abc/empty/256B/chunked vectors all match. */\n'
    'static const u32 ksu_sha256_k[64] = {\n'
    '    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,\n'
    '    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,\n'
    '    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,\n'
    '    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,\n'
    '    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,\n'
    '    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,\n'
    '    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,\n'
    '    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2\n'
    '};\n'
    'struct ksu_sha256_state {\n'
    '    u32 h[8];\n'
    '    u64 len;\n'
    '    u8 buf[64];\n'
    '    u32 buflen;\n'
    '};\n'
    'static void ksu_sha256_block(struct ksu_sha256_state *s, const u8 *p)\n'
    '{\n'
    '    u32 w[64], a, b, c, d, e, f, g, h;\n'
    '    int i;\n'
    '    for (i = 0; i < 16; i++)\n'
    '        w[i] = ((u32)p[4 * i] << 24) | ((u32)p[4 * i + 1] << 16) |\n'
    '               ((u32)p[4 * i + 2] << 8) | p[4 * i + 3];\n'
    '    for (i = 16; i < 64; i++) {\n'
    '        u32 s0 = ((w[i - 15] >> 7) | (w[i - 15] << 25)) ^\n'
    '                 ((w[i - 15] >> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >> 3);\n'
    '        u32 s1 = ((w[i - 2] >> 17) | (w[i - 2] << 15)) ^\n'
    '                 ((w[i - 2] >> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >> 10);\n'
    '        w[i] = w[i - 16] + s0 + w[i - 7] + s1;\n'
    '    }\n'
    '    a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];\n'
    '    e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];\n'
    '    for (i = 0; i < 64; i++) {\n'
    '        u32 S1 = ((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7));\n'
    '        u32 ch = (e & f) ^ (~e & g);\n'
    '        u32 t1 = h + S1 + ch + ksu_sha256_k[i] + w[i];\n'
    '        u32 S0 = ((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10));\n'
    '        u32 maj = (a & b) ^ (a & c) ^ (b & c);\n'
    '        u32 t2 = S0 + maj;\n'
    '        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;\n'
    '    }\n'
    '    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;\n'
    '    s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;\n'
    '}\n'
    'static int ksu_sha256(const unsigned char *data, unsigned int datalen, unsigned char *digest)\n'
    '{\n'
    '    struct ksu_sha256_state s;\n'
    '    int i;\n'
    '    s.h[0] = 0x6a09e667; s.h[1] = 0xbb67ae85; s.h[2] = 0x3c6ef372; s.h[3] = 0xa54ff53a;\n'
    '    s.h[4] = 0x510e527f; s.h[5] = 0x9b05688c; s.h[6] = 0x1f83d9ab; s.h[7] = 0x5be0cd19;\n'
    '    s.len = 0; s.buflen = 0;\n'
    '    {\n'
    '        const u8 *p = data;\n'
    '        u64 remaining = datalen;\n'
    '        while (remaining) {\n'
    '            u32 n = 64 - s.buflen;\n'
    '            if (n > remaining)\n'
    '                n = (u32)remaining;\n'
    '            memcpy(&s.buf[s.buflen], p, n);\n'
    '            s.buflen += n; p += n; remaining -= n;\n'
    '            if (s.buflen == 64) {\n'
    '                ksu_sha256_block(&s, s.buf);\n'
    '                s.buflen = 0;\n'
    '            }\n'
    '        }\n'
    '        u64 bits = (u64)datalen << 3;\n'
    '        u8 pad = 0x80;\n'
    '        u8 z = 0;\n'
    '        u8 be[8];\n'
    '        memcpy(&s.buf[s.buflen], &pad, 1);\n'
    '        s.buflen += 1;\n'
    '        if (s.buflen == 64) {\n'
    '            ksu_sha256_block(&s, s.buf);\n'
    '            s.buflen = 0;\n'
    '        }\n'
    '        while (s.buflen != 56) {\n'
    '            memcpy(&s.buf[s.buflen], &z, 1);\n'
    '            s.buflen += 1;\n'
    '            if (s.buflen == 64) {\n'
    '                ksu_sha256_block(&s, s.buf);\n'
    '                s.buflen = 0;\n'
    '            }\n'
    '        }\n'
    '        for (i = 0; i < 8; i++)\n'
    '            be[i] = (u8)(bits >> (56 - 8 * i));\n'
    '        memcpy(&s.buf[56], be, 8);\n'
    '        ksu_sha256_block(&s, s.buf);\n'
    '    }\n'
    '    for (i = 0; i < 8; i++) {\n'
    '        digest[4 * i] = (u8)(s.h[i] >> 24);\n'
    '        digest[4 * i + 1] = (u8)(s.h[i] >> 16);\n'
    '        digest[4 * i + 2] = (u8)(s.h[i] >> 8);\n'
    '        digest[4 * i + 3] = (u8)(s.h[i]);\n'
    '    }\n'
    '    return 0;\n'
    '}\n'
    '/* ---- y7s-adapt P33: self-contained SHA-256 (end) ---- */\n'
)


def do_p33_embedded_sha256(root):
    # y7s-adapt P33: 见 P33_SHA256_BLOCK 头注。老实现 init_sdesc/calc_hash/
    # ksu_sha256(crypto_alloc_shash) 整段替换为零 ABI 自实现。
    old = (
        'static struct sdesc *init_sdesc(struct crypto_shash *alg)\n'
        '{\n'
        '    struct sdesc *sdesc;\n'
        '    int size;\n'
        '\n'
        '    size = sizeof(struct shash_desc) + crypto_shash_descsize(alg);\n'
        '    sdesc = kzalloc(size, GFP_KERNEL);\n'
        '    if (!sdesc)\n'
        '        return ERR_PTR(-ENOMEM);\n'
        '    sdesc->shash.tfm = alg;\n'
        '    return sdesc;\n'
        '}\n'
        '\n'
        'static int calc_hash(struct crypto_shash *alg, const unsigned char *data, unsigned int datalen, unsigned char *digest)\n'
        '{\n'
        '    struct sdesc *sdesc;\n'
        '    int ret;\n'
        '\n'
        '    sdesc = init_sdesc(alg);\n'
        '    if (IS_ERR(sdesc)) {\n'
        '        pr_info("can\'t alloc sdesc\\n");\n'
        '        return PTR_ERR(sdesc);\n'
        '    }\n'
        '\n'
        '    ret = crypto_shash_digest(&sdesc->shash, data, datalen, digest);\n'
        '    kfree(sdesc);\n'
        '    return ret;\n'
        '}\n'
        '\n'
        'static int ksu_sha256(const unsigned char *data, unsigned int datalen, unsigned char *digest)\n'
        '{\n'
        '    struct crypto_shash *alg;\n'
        '    char *hash_alg_name = "sha256";\n'
        '    int ret;\n'
        '\n'
        '    alg = crypto_alloc_shash(hash_alg_name, 0, 0);\n'
        '    if (IS_ERR(alg)) {\n'
        '        pr_info("can\'t alloc alg %s\\n", hash_alg_name);\n'
        '        return PTR_ERR(alg);\n'
        '    }\n'
        '    ret = calc_hash(alg, data, datalen, digest);\n'
        '    crypto_free_shash(alg);\n'
        '    return ret;\n'
        '}\n'
    )
    return patch_file(root, 'manager/apk_sign.c', old, P33_SHA256_BLOCK,
                      'P33 ksu_sha256 自实现替换 crypto API')


def do_p35_escape_guard(root):
    # y7s-adapt P35: 窗口⑨（p2abs12-pstore）——late-load 的 escape_to_root_for_init
    # 在 rootd daemon（F5 只换 cred@+0x640 的伪造 cred，cred != real_cred）上调
    # commit_creds，其 BUG_ON(task->cred != old) 必炸（pstore pc "copy_creds+0x43c"
    # 系 commit_creds 邻域 kallsyms 误归属）。而本机 sepolicy 引擎已降级、ksu 域
    # 永不存在，此路必是白干 → 用 setup_ksu_cred 的成败旗标直接跳过。
    ok1 = patch_file(
        root, 'selinux/selinux.c',
        'void setup_ksu_cred(void)\n'
        '{\n'
        '    if (transive_to_domain(KERNEL_SU_CONTEXT, ksu_cred, false)) {\n'
        '        pr_err("setup ksu cred failed.\\n");\n'
        '    }\n'
        '}',
        '/* y7s-adapt P35: ksu 域存在性旗标（无 sepolicy 引擎的机型永 false） */\n'
        'bool ksu_domain_ok = false;\n'
        'void setup_ksu_cred(void)\n'
        '{\n'
        '    if (transive_to_domain(KERNEL_SU_CONTEXT, ksu_cred, false)) {\n'
        '        pr_err("setup ksu cred failed.\\n");\n'
        '        ksu_domain_ok = false;\n'
        '    } else {\n'
        '        ksu_domain_ok = true;\n'
        '    }\n'
        '}',
        'P35a setup_ksu_cred 旗标')
    ok2 = patch_file(
        root, 'policy/app_profile.c',
        'void escape_to_root_for_init(void)\n'
        '{\n'
        '    struct cred *cred = prepare_creds();\n'
        '    if (!cred) {\n'
        "        pr_err(\"Failed to prepare init's creds!\\n\");\n"
        '        return;\n'
        '    }\n'
        '\n'
        '    setup_selinux(KERNEL_SU_CONTEXT, cred);\n'
        '    commit_creds(cred);\n'
        '}',
        'extern bool ksu_domain_ok;\n'
        'void escape_to_root_for_init(void)\n'
        '{\n'
        '    struct cred *cred;\n'
        '    /* y7s-adapt P35: 无 ksu 域（sepolicy 已降级）→ 全跳；且当前进程是\n'
        '     * F5 伪造 cred 的 daemon（cred != real_cred），commit_creds 的\n'
        '     * BUG_ON(task->cred != old) 必炸（窗⑨）。 */\n'
        '    if (!ksu_domain_ok) {\n'
        '        pr_info("KernelSU: y7s P35: no ksu domain, skip escape_to_root_for_init\\n");\n'
        '        return;\n'
        '    }\n'
        '    cred = prepare_creds();\n'
        '    if (!cred) {\n'
        "        pr_err(\"Failed to prepare init's creds!\\n\");\n"
        '        return;\n'
        '    }\n'
        '\n'
        '    setup_selinux(KERNEL_SU_CONTEXT, cred);\n'
        '    commit_creds(cred);\n'
        '}',
        'P35b escape_to_root_for_init 守卫')
    return ok1 and ok2


def do_p36_ghostlock_collateral_repair(root):
    # y7s-adapt P36: 窗口⑩（p2abs12b-pstore）——GhostLock F4 读原语的 side-write
    # 把锚值写进 pid1_task+0x648（thread_node.next）。管理器启动触发 uid_procstat
    # 线程遍历 → NULL+4 崩 → 硬看门狗 wdt_arch_reset。
    # 修复法：单线程进程 thread_node 自闭环（next==prev==&signal->thread_head），
    # prev(+0x650) 未被腐蚀 → 内核态读 prev 写回 next，零附加写。
    # 顺带把 F5 side-write 拉花的 pid1_cred->gid(+8) 归零（init 本应 gid=0）。
    ok1 = patch_file(
        root, 'core/init.c',
        '#include "infra/symbol_resolver.h"\n',
        '#include "infra/symbol_resolver.h"\n'
        'extern unsigned long ksu_koreloc_resolve(const char *name);\n',
        'P36a init.c koreloc extern')
    ok2 = patch_file(
        root, 'core/init.c',
        '    pr_info("initializing symbol resolver\\n");\n'
        '    ksu_init_symbol_resolver();\n',
        '    pr_info("initializing symbol resolver\\n");\n'
        '    ksu_init_symbol_resolver();\n'
        '\n'
        '    /* y7s-adapt P36: GhostLock F4 side-write 腐蚀修复 */\n'
        '    {\n'
        '        unsigned char *it = (unsigned char *)ksu_koreloc_resolve("init_task");\n'
        '        if (it) {\n'
        '            unsigned long p1_tasks = *(unsigned long *)(it + 0x508);\n'
        '            unsigned char *p1 = (unsigned char *)(p1_tasks - 0x508);\n'
        '            unsigned long *tn = (unsigned long *)(p1 + 0x648);\n'
        '            unsigned char *c1 = (unsigned char *)(*(unsigned long *)(p1 + 0x640));\n'
        '            if (tn[0] != tn[1]) {\n'
        '                pr_info("KernelSU: y7s P36: repair pid1 thread_node.next 0x%lx -> 0x%lx\\n",\n'
        '                        tn[0], tn[1]);\n'
        '                tn[0] = tn[1];\n'
        '            }\n'
        '            if (c1 && *(unsigned int *)(c1 + 8) != 0) {\n'
        '                pr_info("KernelSU: y7s P36: repair pid1 cred.gid %x -> 0\\n",\n'
        '                        *(unsigned int *)(c1 + 8));\n'
        '                *(unsigned int *)(c1 + 8) = 0;\n'
        '            }\n'
        '        }\n'
        '    }\n',
        'P36b pid1 腐蚀修复')
    return ok1 and ok2


def do_p38_init_state_dump(root):
    # y7s-adapt P38: dmesg 对 shell/rootd 全不可读（kallsyms 剪、/dev/kmsg pread 不适配、
    # logcat kernel 空、pstore 60KB 滚动窗口太窄）——模块 init 尾部把关键状态写进
    # /data/local/tmp/ksu_init.log，rootd cat 离线判读。
    ok = patch_file(
        root, 'core/init.c',
        '#ifdef MODULE\n'
        '#ifndef CONFIG_KSU_DEBUG\n'
        '    kobject_del(&THIS_MODULE->mkobj.kobj);\n'
        '#endif\n'
        '#endif\n'
        '    return 0;\n'
        '}\n'
        '\n'
        'void __exit kernelsu_exit(void)\n',
        '    /* y7s-adapt P38+P39: 状态外显 via module_param——filp_open 在模块 init\n'
        '     * 上下文静默失败（IS_ERR 无痕）；sysfs 通道须跳过 kobject_del。 */\n'
        '    do {\n'
        '        unsigned long *sct = (unsigned long *)ksu_koreloc_resolve("sys_call_table");\n'
        '        ksu_dbg_slide = ksu_koreloc_resolve("_text") - 0xffffff8008080800UL;\n'
        '        ksu_dbg_sct = (unsigned long)sct;\n'
        '        ksu_dbg_t42 = sct ? sct[42] : 0UL;\n'
        '        ksu_dbg_ni = ksu_koreloc_resolve("sys_ni_syscall");\n'
        '        ksu_dbg_mgr = (int)ksu_manager_appid;\n'
        '        ksu_dbg_enf = (int)getenforce();\n'
        '    } while (0);\n'
        '\n'
        '    return 0;\n'
        '}\n'
        '\n'
        'void __exit kernelsu_exit(void)\n',
        'P38b init 状态外显(module_param)')
    ok2 = patch_file(
        root, 'core/init.c',
        'int __init kernelsu_init(void)\n',
        'extern uid_t ksu_manager_appid;\n'
        'static unsigned long ksu_dbg_slide, ksu_dbg_sct, ksu_dbg_t42, ksu_dbg_ni;\n'
        'static int ksu_dbg_mgr = -1, ksu_dbg_enf = -1;\n'
        'module_param_named(dbg_slide, ksu_dbg_slide, ulong, 0444);\n'
        'module_param_named(dbg_sct, ksu_dbg_sct, ulong, 0444);\n'
        'module_param_named(dbg_t42, ksu_dbg_t42, ulong, 0444);\n'
        'module_param_named(dbg_ni, ksu_dbg_ni, ulong, 0444);\n'
        'module_param_named(dbg_mgr, ksu_dbg_mgr, int, 0444);\n'
        'module_param_named(dbg_enf, ksu_dbg_enf, int, 0444);\n'
        '\n'
        'int __init kernelsu_init(void)\n',
        'P39a module_param 声明')
    return ok and ok2


def do_p40_throne_incfs(root):
    """P40: Android 11 /data/app/~~*/pkg dirs are INCFS mounts (s_magic
    0x5346434e49 = "INCFS"); search_manager skips them via the ext-magic
    guard, so base.apk is never found, the crown never happens,
    is_uid_manager stays false at every manager fork, no fd is injected.
    Fix both ways: (a) accept INCFS magic in the scan; (b) if the scan
    produced no crown, crown the packages.list uid directly."""
    NL = chr(10)
    ok = patch_file(
        root, 'manager/throne_tracker.c',
        NL.join(['            if (file->f_inode->i_sb->s_magic != data_app_magic) {']),
        NL.join(['            /* y7s-adapt P40a: accept INCFS-mounted package dirs */',
                 '            if (file->f_inode->i_sb->s_magic != data_app_magic &&',
                 '                file->f_inode->i_sb->s_magic != 0x5346434e49UL /* INCFS */) {']),
        'P40a INCFS magic accept')
    ok2 = patch_file(
        root, 'manager/throne_tracker.c',
        NL.join(['        search_manager("/data/app", 2, &uid_list);',
                 '        pr_info("Search manager finished' + chr(92) + 'n");',
                 '    }']),
        NL.join(['        search_manager("/data/app", 2, &uid_list);',
                 '        pr_info("Search manager finished' + chr(92) + 'n");',
                 '        /* y7s-adapt P40b: fallback crown from packages.list on INCFS skip */',
                 '        if (!ksu_is_manager_appid_valid() &&',
                 '            manager_package_uid != KSU_INVALID_APPID) {',
                 '            pr_info("y7s P40b: fallback crown manager uid=%d from packages.list' + chr(92) + 'n",',
                 '                    manager_package_uid);',
                 '            ksu_set_manager_appid(manager_package_uid);',
                 '        }',
                 '    }']),
        'P40b packages.list fallback crown')
    return ok and ok2

def do_p41_direct_table_backend(root):
    """P41: this kernel has no CONFIG_FTRACE_SYSCALLS, so the sys_enter
    tracepoint redirect never fires and the five registered hooks
    (setresuid 147 / execve 221 / execveat 281 / newfstatat 79 /
    faccessat 48 - all per this kernel asm-generic unistd.h) are dead.
    Direct table backend: write five thin stubs into the slots; the stubs
    forward to the hook functions; the hooks call the ORIGINALS from a
    saved copy (calling the live table would recurse stub->hook->stub)."""
    J = chr(10)
    ok = patch_file(
        root, 'hook/syscall_hook.h',
        J.join(['extern syscall_fn_t *ksu_syscall_table;']),
        J.join(['extern syscall_fn_t *ksu_syscall_table;',
                 '',
                 '/* y7s-adapt P41: call a SAVED original (pre-patch) syscall */',
                 'long ksu_call_saved_syscall(int nr, const struct pt_regs *regs);']),
        'P41h saved-syscall extern')
    ok2 = patch_file(
        root, 'hook/syscall_event_bridge.c',
        'ksu_syscall_table[orig_nr](regs)',
        'ksu_call_saved_syscall(orig_nr, regs)',
        'P41b bridge calls saved originals',
        count=4)
    ok3 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['',
                 'void __init ksu_syscall_hook_init(void)',
                 '{',
                 '    int ni_slot;']),
        J.join(['',
                 '/* ---- y7s-adapt P41: five-slot direct table backend ---- */',
                 'static syscall_fn_t ksu_orig_saved[__NR_syscalls];',
                 'static bool ksu_orig_saved_done;',
                 '',
                 'long ksu_call_saved_syscall(int nr, const struct pt_regs *regs)',
                 '{',
                 '    syscall_fn_t fn;',
                 '    if (nr < 0 || nr >= __NR_syscalls || !ksu_orig_saved_done)',
                 '        return -ENOSYS;',
                 '    fn = ksu_orig_saved[nr];',
                 '    if (!fn)',
                 '        return -ENOSYS;',
                 '    return fn(regs);',
                 '}',
                 '',
                 'extern long ksu_hook_setresuid(int orig_nr, const struct pt_regs *regs);',
                 'extern long ksu_hook_execve(int orig_nr, const struct pt_regs *regs);',
                 'extern long ksu_hook_execveat(int orig_nr, const struct pt_regs *regs);',
                 'extern long ksu_hook_newfstatat(int orig_nr, const struct pt_regs *regs);',
                 'extern long ksu_hook_faccessat(int orig_nr, const struct pt_regs *regs);',
                 '',
                 'static long __nocfi ksu_stub_setresuid(const struct pt_regs *regs)',
                 '    { return ksu_hook_setresuid(__NR_setresuid, regs); }',
                 'static long __nocfi ksu_stub_execve(const struct pt_regs *regs)',
                 '    { return ksu_hook_execve(__NR_execve, regs); }',
                 'static long __nocfi ksu_stub_execveat(const struct pt_regs *regs)',
                 '    { return ksu_hook_execveat(__NR_execveat, regs); }',
                 'static long __nocfi ksu_stub_newfstatat(const struct pt_regs *regs)',
                 '    { return ksu_hook_newfstatat(__NR_newfstatat, regs); }',
                 'static long __nocfi ksu_stub_faccessat(const struct pt_regs *regs)',
                 '    { return ksu_hook_faccessat(__NR_faccessat, regs); }',
                 '',
                 'void __init ksu_syscall_hook_init(void)',
                 '{',
                 '    int ni_slot;']),
        'P41a stubs+saved-orig infrastructure')
    ok4 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['    ksu_dispatcher_nr = ni_slot;',
                 '    ksu_syscall_table_hook(ksu_dispatcher_nr, (syscall_fn_t)ksu_syscall_dispatcher, NULL);',
                 '    pr_info("dispatcher installed at slot %d' + chr(92) + 'n", ksu_dispatcher_nr);',
                 '}']),
        J.join(['    ksu_dispatcher_nr = ni_slot;',
                 '    ksu_syscall_table_hook(ksu_dispatcher_nr, (syscall_fn_t)ksu_syscall_dispatcher, NULL);',
                 '    pr_info("dispatcher installed at slot %d' + chr(92) + 'n", ksu_dispatcher_nr);',
                 '',
                 '    /* y7s-adapt P41: save originals, then write the five stubs. */',
                 '    {',
                 '        static const int stub_nrs[5] = { __NR_setresuid, __NR_execve, __NR_execveat,',
                 '                                      __NR_newfstatat, __NR_faccessat };',
                 '        static long (*const stub_fns[5])(const struct pt_regs *) = {',
                 '            ksu_stub_setresuid, ksu_stub_execve, ksu_stub_execveat,',
                 '            ksu_stub_newfstatat, ksu_stub_faccessat };',
                 '        int i;',
                 '        for (i = 0; i < 5; i++)',
                 '            ksu_orig_saved[stub_nrs[i]] = ksu_syscall_table[stub_nrs[i]];',
                 '        ksu_orig_saved_done = true;',
                 '        for (i = 0; i < 5; i++) {',
                 '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',
                 '            pr_info("y7s P41: slot %d -> stub %pS' + chr(92) + 'n", stub_nrs[i], stub_fns[i]);',
                 '        }',
                 '    }',
                 '}']),
        'P41c init five-slot patch loop')
    return ok and ok2 and ok3 and ok4

def do_p42_setresuid_debug(root):
    """P42: temporary verbose print in ksu_handle_setresuid - the P40 crown
    (uid=10254) and P41 stubs landed but the manager fork produced no
    "ksu fd installed" line. Print old/new/manager uid on every call to
    see whether the stub fires at zygote forks at all and what new_uid
    arrives for the manager package."""
    J = chr(10)
    ok = patch_file(
        root, 'hook/setuid_hook.c',
        J.join(['int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)',
                 '{']),
        J.join(['int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)',
                 '{',
                 '    pr_info("y7s P42: setresuid old=%d new=%d mgr=%d' + chr(92) + 'n",',
                 '            old_uid, new_uid, (int)ksu_get_manager_appid());']),
        'P42 setresuid debug print')
    return ok

def do_p43_slot_readback(root):
    """P43: the "patch syscall" print happens BEFORE ksu_patch_text, so a
    silent write failure is invisible. Print the READBACK of the slot after
    each patch - this is the only ground truth for whether the table write
    landed. (Also: NEVER gadget-leak inside the syscall table region - the
    +8 side-write corrupts the adjacent slot and panics the next caller.)"""
    J = chr(10)
    ok = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['        for (i = 0; i < 5; i++) {',
                 '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',
                 '            pr_info("y7s P41: slot %d -> stub %pS' + chr(92) + 'n", stub_nrs[i], stub_fns[i]);',
                 '        }']),
        J.join(['        for (i = 0; i < 5; i++) {',
                 '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',
                 '            pr_info("y7s P41: slot %d -> stub %pS' + chr(92) + 'n", stub_nrs[i], stub_fns[i]);',
                 '            pr_info("y7s P43: slot %d readback=0x%lx (stub=0x%lx)' + chr(92) + 'n",',
                 '                    stub_nrs[i],',
                 '                    (unsigned long)READ_ONCE(ksu_syscall_table[stub_nrs[i]]),',
                 '                    (unsigned long)stub_fns[i]);',
                 '        }',
                 '    pr_info("y7s P43: slot 42 readback=0x%lx ni=0x%lx' + chr(92) + 'n",',
                 '        (unsigned long)READ_ONCE(ksu_syscall_table[42]),',
                 '        ksu_koreloc_resolve("sys_ni_syscall"));']),
        'P43 slot readback prints')
    return ok

def do_p44_fixmap_phys(root):
    """P44: P43 readback proves the poke never lands. Root cause is NOT the
    fixmap primitive (the code already used set_fixmap_offset/clear_fixmap) but
    the physical address fed into it: a 2MB *block* descriptor carries the
    memory attributes in bits [11:0] (AF@10, SH@9:8, AP@7:6, AttrIndx@4:2,
    TYPE@1:0), so `pmd_val(pmd) & PHYS_MASK` returns block_base | attrs.
    set_fixmap_offset() splits that value with PAGE_MASK, so the attribute
    bits ended up in the in-page offset -> every poke landed ~0x7xx bytes past
    the target, still inside the same page (hence no fault, and P43 reading
    the untouched slot back). The kernel's own accessors mask for exactly this
    reason: asm/pgtable.h pmd_page()/pte_pfn() use `& PHYS_MASK & PAGE_MASK`.
    Fix: strip with PAGE_MASK, take the in-page offset from the target address
    itself, cross-check the fixmap alias against the original mapping (refuse
    to write blind if they disagree), and print the full chain under P44.
    """
    J = chr(10)
    ok = patch_file(
        root, 'hook/arm64/patch_memory.c',
        '#define __pte_to_phys(pte) (pte_val(pte) & PHYS_MASK)' + J +
        '#define __pmd_to_phys(pmd) (pmd_val(pmd) & PHYS_MASK)',
        '#define __pte_to_phys(pte) (pte_val(pte) & PHYS_MASK & PAGE_MASK)' + J +
        '#define __pmd_to_phys(pmd) (pmd_val(pmd) & PHYS_MASK & PAGE_MASK)',
        'P44a __pte/__pmd_to_phys 去掉属性位')
    ok = patch_file(
        root, 'hook/arm64/patch_memory.c',
        J.join(['struct patch_text_info {',
                 '    void *dst;',
                 '    void *src;',
                 '    size_t len;',
                 '    atomic_t cpu_count;',
                 '    int flags;',
                 '};']),
        J.join(['struct patch_text_info {',
                 '    void *dst;',
                 '    void *src;',
                 '    size_t len;',
                 '    atomic_t cpu_count;',
                 '    int flags;',
                 '    /* y7s-adapt P44: phys derivation + readback diagnostics */',
                 '    unsigned long phy_raw;',
                 '    unsigned long phy;',
                 '    unsigned long map;',
                 '    unsigned long pre;',
                 '    unsigned long winpre;',
                 '    unsigned long winrb;',
                 '    unsigned long post;',
                 '    int alias;',
                 '};']),
        'P44b 诊断字段') and ok
    ok = patch_file(
        root, 'hook/arm64/patch_memory.c',
        J.join(['static int ksu_patch_text_nosync(void *dst, void *src, size_t len, int flags)',
                 '{',
                 '    unsigned long p = (unsigned long)dst;',
                 '    int ret;',
                 '',
                 '    int phy_err;',
                 '    unsigned long phy = phys_from_virt(p, &phy_err);',
                 '    if (phy_err) {',
                 '        ret = phy_err;',
                 '        goto err;',
                 '    }',
                 '',
                 '    void *map = set_fixmap_offset(FIX_TEXT_POKE0, phy);',
                 '',
                 '    ret = (int)copy_to_kernel_nofault(map, src, len);',
                 '',
                 '    clear_fixmap(FIX_TEXT_POKE0);']),
        J.join(['static int ksu_patch_text_nosync(void *dst, void *src, size_t len, int flags,',
                 '                                  struct patch_text_info *dbg)',
                 '{',
                 '    unsigned long p = (unsigned long)dst;',
                 '    unsigned long phy_raw = 0, phy = 0, page = 0, off = 0, pre = 0, winpre = 0;',
                 '    void *map;',
                 '    int ret;',
                 '',
                 '    int phy_err;',
                 '    phy_raw = phys_from_virt(p, &phy_err);',
                 '    if (phy_err) {',
                 '        ret = phy_err;',
                 '        goto err;',
                 '    }',
                 '',
                 '    /* y7s-adapt P44: 属性位(AF|SH|AP|AttrIndx 在 [11:0])必须掩掉，',
                 '     * 页内偏移取自目标地址本身——否则 set_fixmap_offset 把属性位',
                 '     * 当偏移，poke 落到目标后 ~0x7xx 字节（同页内，不 fault）。 */',
                 '    page = phy_raw & PAGE_MASK;',
                 '    off = p & (PAGE_SIZE - 1);',
                 '    if (!page || off + len > PAGE_SIZE) {',
                 '        ret = -EINVAL;',
                 '        goto err;',
                 '    }',
                 '    phy = page + off;',
                 '    dbg->phy_raw = phy_raw;',
                 '    dbg->phy = phy;',
                 '',
                 '    map = set_fixmap_offset(FIX_TEXT_POKE0, phy);',
                 '    dbg->map = (unsigned long)map;',
                 '',
                 '    /* 别名自检：一律走 probe_kernel_read（带异常表）——stop_machine',
                 '     * 内其余 CPU 正在自旋，raw ldr 一旦 fault 就不能走慢速缺页路径，',
                 '     * 实测两次 insmod 都是静默重启（无 panic 文本、pstore 无新记录）',
                 '     * = 挂死在 stop_machine，不是普通 oops。窗口读失败按 alias=2 报错。 */',
                 '    pre = 0;',
                 '    winpre = 0;',
                 '    dbg->pre = 0;',
                 '    dbg->alias = -1;',
                 '    if (len >= sizeof(unsigned long)) {',
                 '        dbg->alias = 2;',
                 '        if (!probe_kernel_read(&pre, dst, sizeof(pre)) &&',
                 '            !probe_kernel_read(&winpre, map, sizeof(winpre))) {',
                 '            dbg->pre = pre;',
                 '            dbg->winpre = winpre;',
                 '            dbg->alias = (winpre == pre) ? 1 : 0;',
                 '        }',
                 '    }',
                 '    if (dbg->alias == 0 || dbg->alias == 2) {',
                 '        clear_fixmap(FIX_TEXT_POKE0);',
                 '        ret = (dbg->alias == 0) ? -EIO : -EFAULT;',
                 '        goto err;',
                 '    }',
                 '',
                 '    ret = (int)copy_to_kernel_nofault(map, src, len);',
                 '',
                 '    if (len >= sizeof(unsigned long)) {',
                 '        dbg->winrb = 0;',
                 '        dbg->post = 0;',
                 '        probe_kernel_read(&dbg->winrb, map, sizeof(dbg->winrb));',
                 '        probe_kernel_read(&dbg->post, dst, sizeof(dbg->post));',
                 '    }',
                 '',
                 '    clear_fixmap(FIX_TEXT_POKE0);']),
        'P44c 写路径 phys 修正 + 别名自检') and ok
    ok = patch_file(
        root, 'hook/arm64/patch_memory.c',
        '        ret = ksu_patch_text_nosync(dst, src, len, flags);',
        '        ret = ksu_patch_text_nosync(dst, src, len, flags, pp);',
        'P44d cb 传诊断结构') and ok
    ok = patch_file(
        root, 'hook/arm64/patch_memory.c',
        '    ret = stop_machine(ksu_patch_text_cb, &info, cpu_online_mask);',
        J.join(['    ret = stop_machine(ksu_patch_text_cb, &info, cpu_online_mask);',
                 '    pr_info("y7s P44: dst=0x%lx len=%zu phys_raw=0x%lx phys=0x%lx map=0x%lx' +
                 chr(92) + 'n",',
                 '            (unsigned long)dst, len, info.phy_raw, info.phy, info.map);',
                 '    pr_info("y7s P44: alias=%d pre=0x%lx winpre=0x%lx winrb=0x%lx post=0x%lx ret=%d' +
                 chr(92) + 'n",',
                 '            info.alias, info.pre, info.winpre, info.winrb, info.post, ret);']),
        'P44e P44 解码打印') and ok
    return ok

def do_p45_canary(root):
    """P45 CANARY: with the P44 phys fix in place, both "write landed" (the
    forward stubs would fire into vendor thunks -> wild br -> silent reset)
    and "write did not land" look like an instant reboot, so P44 boots could
    never produce a readback line. Canary build: install NOTHING except the
    dispatcher at the ni slot (no five forward stubs, no saved-original
    forwarding) and print all six slots read-only. The dispatcher slot
    readback is the single ground truth for the write path:
    readback==dispatcher  => table write lands, P44 fix works;
    readback==ni          => write still not landing;
    silent reboot         => the fixmap physical write itself is being
                             intercepted (MKP/hypervisor theory)."""
    J = chr(10)
    ok = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['        for (i = 0; i < 5; i++) {',
                 '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',
                 '            pr_info("y7s P41: slot %d -> stub %pS' + chr(92) + 'n", stub_nrs[i], stub_fns[i]);',
                 '            pr_info("y7s P43: slot %d readback=0x%lx (stub=0x%lx)' + chr(92) + 'n",',
                 '                    stub_nrs[i],',
                 '                    (unsigned long)READ_ONCE(ksu_syscall_table[stub_nrs[i]]),',
                 '                    (unsigned long)stub_fns[i]);',
                 '        }',
                 '    pr_info("y7s P43: slot 42 readback=0x%lx ni=0x%lx' + chr(92) + 'n",',
                 '        (unsigned long)READ_ONCE(ksu_syscall_table[42]),',
                 '        ksu_koreloc_resolve("sys_ni_syscall"));']),
        J.join(['        /* y7s-adapt P45 CANARY: zero forwarding, zero five-slot',
                 '         * writes. The only table write in this build is the',
                 '         * dispatcher at the ni slot (installed above). */',
                 '        for (i = 0; i < 5; i++)',
                 '            pr_info("y7s P45: slot %d untouched=0x%lx' + chr(92) + 'n",',
                 '                stub_nrs[i],',
                 '                (unsigned long)READ_ONCE(ksu_syscall_table[stub_nrs[i]]));',
                 '    pr_info("y7s P45: slot %d readback=0x%lx (dispatcher=0x%lx, ni=0x%lx)' + chr(92) + 'n",',
                 '        ksu_dispatcher_nr,',
                 '        (unsigned long)READ_ONCE(ksu_syscall_table[ksu_dispatcher_nr]),',
                 '        (unsigned long)ksu_syscall_dispatcher,',
                 '        ksu_koreloc_resolve("sys_ni_syscall"));']),
        'P45 canary: no five-slot writes, dispatcher-only readback')
    return ok

def do_p46_full_install(root):
    """P46: the P45 canary proved the table write lands (slot42
    readback==dispatcher) and that a lone ni-slot write does not reboot the
    device, so the P44 3/3 silent reboots are attributed to the forward
    landmine: slots 147/221/281 hold 8-byte vendor thunks (movz x20,#idx;
    b common) and calling one as syscall_fn_t(pt_regs*) jumps wild.
    Fix: resolve the REAL functions once at init from the vendor second-level
    table (base = thunk147_static - 0x11c, runtime-filled, indexed
    setresuid=10/execve=2/execveat=3 - derived from the device ELF
    kernel/vmlinux_y7s_A11.elf R_AARCH64_RELATIVE addend 0xffffff80080a0b70),
    forward to those instead of the saved thunks, then install all five
    stubs with readback prints (expected readback==stub per P45)."""
    J = chr(10)
    ok = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['long ksu_call_saved_syscall(int nr, const struct pt_regs *regs)',
                 '{',
                 '    syscall_fn_t fn;',
                 '    if (nr < 0 || nr >= __NR_syscalls || !ksu_orig_saved_done)',
                 '        return -ENOSYS;',
                 '    fn = ksu_orig_saved[nr];',
                 '    if (!fn)',
                 '        return -ENOSYS;',
                 '    return fn(regs);',
                 '}']),
        J.join(['/* y7s-adapt P46: real functions behind the vendor thunks. */',
                 'static syscall_fn_t ksu_real_setresuid, ksu_real_execve, ksu_real_execveat;',
                 '',
                 'long ksu_call_saved_syscall(int nr, const struct pt_regs *regs)',
                 '{',
                 '    syscall_fn_t fn;',
                 '    if (!ksu_orig_saved_done)',
                 '        return -ENOSYS;',
                 '    switch (nr) {',
                 '    case __NR_setresuid: fn = ksu_real_setresuid; break;',
                 '    case __NR_execve: fn = ksu_real_execve; break;',
                 '    case __NR_execveat: fn = ksu_real_execveat; break;',
                 '    default:',
                 '        if (nr < 0 || nr >= __NR_syscalls)',
                 '            return -ENOSYS;',
                 '        fn = ksu_orig_saved[nr];',
                 '        break;',
                 '    }',
                 '    if (!fn)',
                 '        return -ENOSYS;',
                 '    return fn(regs);',
                 '}']),
        'P46a saved-syscall forwards to real functions')
    ok2 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['        /* y7s-adapt P45 CANARY: zero forwarding, zero five-slot',
                 '         * writes. The only table write in this build is the',
                 '         * dispatcher at the ni slot (installed above). */',
                 '        for (i = 0; i < 5; i++)',
                 '            pr_info("y7s P45: slot %d untouched=0x%lx' + chr(92) + 'n",',
                 '                stub_nrs[i],',
                 '                (unsigned long)READ_ONCE(ksu_syscall_table[stub_nrs[i]]));',
                 '    pr_info("y7s P45: slot %d readback=0x%lx (dispatcher=0x%lx, ni=0x%lx)' + chr(92) + 'n",',
                 '        ksu_dispatcher_nr,',
                 '        (unsigned long)READ_ONCE(ksu_syscall_table[ksu_dispatcher_nr]),',
                 '        (unsigned long)ksu_syscall_dispatcher,',
                 '        ksu_koreloc_resolve("sys_ni_syscall"));']),
        J.join(['        /* y7s-adapt P46: resolve the real functions behind the',
                 '         * vendor thunks BEFORE any stub is written. */',
                 '        {',
                 '            unsigned long t147 = (unsigned long)ksu_orig_saved[__NR_setresuid];',
                 '            unsigned int tw = *(volatile unsigned int *)t147;',
                 '            pr_info("y7s P46: slot147 saved=0x%lx word=0x%08x' + chr(92) + 'n",',
                 '                t147, tw);',
                 '            if (tw == 0xd2800154u) {',
                 '                unsigned long *vend = (unsigned long *)(t147 - 0x11c);',
                 '                ksu_real_setresuid = (syscall_fn_t)vend[10];',
                 '                ksu_real_execve = (syscall_fn_t)vend[2];',
                 '                ksu_real_execveat = (syscall_fn_t)vend[3];',
                 '                pr_info("y7s P46: vend=0x%lx setresuid=0x%lx execve=0x%lx execveat=0x%lx' + chr(92) + 'n",',
                 '                    (unsigned long)vend, (unsigned long)ksu_real_setresuid,',
                 '                    (unsigned long)ksu_real_execve, (unsigned long)ksu_real_execveat);',
                 '            } else {',
                 '                pr_info("y7s P46: slot147 not a thunk, direct forward' + chr(92) + 'n");',
                 '                ksu_real_setresuid = ksu_orig_saved[__NR_setresuid];',
                 '                ksu_real_execve = ksu_orig_saved[__NR_execve];',
                 '                ksu_real_execveat = ksu_orig_saved[__NR_execveat];',
                 '            }',
                 '        }',
                 '        for (i = 0; i < 5; i++) {',
                 '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',
                 '            pr_info("y7s P46: slot %d -> stub %pS readback=0x%lx' + chr(92) + 'n",',
                 '                stub_nrs[i], stub_fns[i],',
                 '                (unsigned long)READ_ONCE(ksu_syscall_table[stub_nrs[i]]));',
                 '        }']),
        'P46b resolve real functions + full five-slot install with readback')
    return ok and ok2

def do_p47_cabi(root):
    """P47: THE ABI truth. Donor arch/arm64/kernel/entry.S el0_svc:
        ldr x16, [stbl, xscno, lsl #3]
        blr x16                  // x0-x7 still hold the USER ARGS
    On 4.14 arm64 the table entries are plain C-ABI functions
    (sys_setresuid(uid_t,uid_t,uid_t)); the pt_regs-pointer convention
    (syscall_fn_t) is 4.17+. Our P41 stubs declared pt_regs* and trusted x0
    as the frame pointer -> the first real setresuid after the write landed
    dereferenced a uid as a pointer -> silent reset (P46 crash).
    Fix both boundaries:
    - stub entry: recover the real frame with current_pt_regs() (the el0_svc
      frame sits at the top of the current kernel stack), never trust x0;
    - forward exit: call the saved/real function with C ABI - load
      regs->regs[0..7] into x0-x7 (exactly what the vendor thunk's common
      segment does: ldp x0,x1,[sp] ... br x16)."""
    J = chr(10)
    ok = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['static long __nocfi ksu_stub_setresuid(const struct pt_regs *regs)',
                 '    { return ksu_hook_setresuid(__NR_setresuid, regs); }',
                 'static long __nocfi ksu_stub_execve(const struct pt_regs *regs)',
                 '    { return ksu_hook_execve(__NR_execve, regs); }',
                 'static long __nocfi ksu_stub_execveat(const struct pt_regs *regs)',
                 '    { return ksu_hook_execveat(__NR_execveat, regs); }',
                 'static long __nocfi ksu_stub_newfstatat(const struct pt_regs *regs)',
                 '    { return ksu_hook_newfstatat(__NR_newfstatat, regs); }',
                 'static long __nocfi ksu_stub_faccessat(const struct pt_regs *regs)',
                 '    { return ksu_hook_faccessat(__NR_faccessat, regs); }']),
        J.join(['/* y7s-adapt P47: 4.14 arm64 el0_svc calls table entries with the',
                 ' * syscall args in x0-x7 (C ABI), NOT a pt_regs pointer. */',
                 'static long __nocfi ksu_stub_setresuid(const struct pt_regs *unused)',
                 '    { return ksu_hook_setresuid(__NR_setresuid, task_pt_regs(current)); }',
                 'static long __nocfi ksu_stub_execve(const struct pt_regs *unused)',
                 '    { return ksu_hook_execve(__NR_execve, task_pt_regs(current)); }',
                 'static long __nocfi ksu_stub_execveat(const struct pt_regs *unused)',
                 '    { return ksu_hook_execveat(__NR_execveat, task_pt_regs(current)); }',
                 'static long __nocfi ksu_stub_newfstatat(const struct pt_regs *unused)',
                 '    { return ksu_hook_newfstatat(__NR_newfstatat, task_pt_regs(current)); }',
                 'static long __nocfi ksu_stub_faccessat(const struct pt_regs *unused)',
                 '    { return ksu_hook_faccessat(__NR_faccessat, task_pt_regs(current)); }']),
        'P47a stubs recover frame via current_pt_regs')
    ok2 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['long ksu_call_saved_syscall(int nr, const struct pt_regs *regs)',
                 '{',
                 '    syscall_fn_t fn;',
                 '    if (!ksu_orig_saved_done)',
                 '        return -ENOSYS;',
                 '    switch (nr) {',
                 '    case __NR_setresuid: fn = ksu_real_setresuid; break;',
                 '    case __NR_execve: fn = ksu_real_execve; break;',
                 '    case __NR_execveat: fn = ksu_real_execveat; break;',
                 '    default:',
                 '        if (nr < 0 || nr >= __NR_syscalls)',
                 '            return -ENOSYS;',
                 '        fn = ksu_orig_saved[nr];',
                 '        break;',
                 '    }',
                 '    if (!fn)',
                 '        return -ENOSYS;',
                 '    return fn(regs);',
                 '}']),
        J.join(['long ksu_call_saved_syscall(int nr, const struct pt_regs *regs)',
                 '{',
                 '    long (*fn8)(unsigned long, unsigned long, unsigned long, unsigned long,',
                 '                unsigned long, unsigned long, unsigned long, unsigned long);',
                 '    syscall_fn_t fn;',
                 '    if (!ksu_orig_saved_done || !regs)',
                 '        return -ENOSYS;',
                 '    switch (nr) {',
                 '    case __NR_setresuid: fn = ksu_real_setresuid; break;',
                 '    case __NR_execve: fn = ksu_real_execve; break;',
                 '    case __NR_execveat: fn = ksu_real_execveat; break;',
                 '    default:',
                 '        if (nr < 0 || nr >= __NR_syscalls)',
                 '            return -ENOSYS;',
                 '        fn = ksu_orig_saved[nr];',
                 '        break;',
                 '    }',
                 '    if (!fn)',
                 '        return -ENOSYS;',
                 '    fn8 = (void *)fn;',
                 '    return fn8(regs->regs[0], regs->regs[1], regs->regs[2], regs->regs[3],',
                 '               regs->regs[4], regs->regs[5], regs->regs[6], regs->regs[7]);',
                 '}']),
        'P47b forward with C ABI (x0-x7 from pt_regs)')
    ok3 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        '/* ---- y7s-adapt P41: five-slot direct table backend ---- */',
        J.join(['/* y7s-adapt P47: task_pt_regs(current) lives in <asm/processor.h>. */',
                 '#include <asm/processor.h>',
                 '/* ---- y7s-adapt P41: five-slot direct table backend ---- */']),
        'P47c include asm/processor.h')
    return ok and ok2 and ok3

def do_p48_passthrough_probe(root):
    """P48: P46 (pt_regs stubs) and P47 (C-ABI recovered frame) both crash
    within seconds of insmod - the first newfstatat/setresuid through a
    stub kills the box, and silent resets leave no pstore, so one binary
    discriminator per boot: PASS-THROUGH stubs. The stubs skip the entire
    hook chain and only forward to the saved/real function via the P47
    C-ABI path, printing the first few calls per slot. Survive => the
    forwarding mechanism is sound and the crash lives in the hook chain;
    crash => the forwarding itself (vend table / C-ABI / vendor monitor)
    is the killer. Either way the next round knows where to dig."""
    J = chr(10)
    ok = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['/* y7s-adapt P47: 4.14 arm64 el0_svc calls table entries with the',
                 ' * syscall args in x0-x7 (C ABI), NOT a pt_regs pointer. */',
                 'static long __nocfi ksu_stub_setresuid(const struct pt_regs *unused)',
                 '    { return ksu_hook_setresuid(__NR_setresuid, task_pt_regs(current)); }',
                 'static long __nocfi ksu_stub_execve(const struct pt_regs *unused)',
                 '    { return ksu_hook_execve(__NR_execve, task_pt_regs(current)); }',
                 'static long __nocfi ksu_stub_execveat(const struct pt_regs *unused)',
                 '    { return ksu_hook_execveat(__NR_execveat, task_pt_regs(current)); }',
                 'static long __nocfi ksu_stub_newfstatat(const struct pt_regs *unused)',
                 '    { return ksu_hook_newfstatat(__NR_newfstatat, task_pt_regs(current)); }',
                 'static long __nocfi ksu_stub_faccessat(const struct pt_regs *unused)',
                 '    { return ksu_hook_faccessat(__NR_faccessat, task_pt_regs(current)); }']),
        J.join(['/* y7s-adapt P48 DIAGNOSTIC: pass-through stubs - no hook logic,',
                 ' * only forwarding + a per-slot call counter (first 3 calls). */',
                 'static int ksu_fwd_probe_seen[5];',
                 'static long __nocfi ksu_fwd_probe(int idx, int nr)',
                 '{',
                 '    if (idx >= 0 && idx < 5 && ksu_fwd_probe_seen[idx] < 3) {',
                 '        ksu_fwd_probe_seen[idx]++;',
                 '        pr_info("y7s P48: fwd probe slot %d nr=%d call #%d' + chr(92) + 'n",',
                 '            idx, nr, ksu_fwd_probe_seen[idx]);',
                 '    }',
                 '    return ksu_call_saved_syscall(nr, task_pt_regs(current));',
                 '}',
                 'static long __nocfi ksu_stub_setresuid(const struct pt_regs *unused)',
                 '    { return ksu_fwd_probe(0, __NR_setresuid); }',
                 'static long __nocfi ksu_stub_execve(const struct pt_regs *unused)',
                 '    { return ksu_fwd_probe(1, __NR_execve); }',
                 'static long __nocfi ksu_stub_execveat(const struct pt_regs *unused)',
                 '    { return ksu_fwd_probe(2, __NR_execveat); }',
                 'static long __nocfi ksu_stub_newfstatat(const struct pt_regs *unused)',
                 '    { return ksu_fwd_probe(3, __NR_newfstatat); }',
                 'static long __nocfi ksu_stub_faccessat(const struct pt_regs *unused)',
                 '    { return ksu_fwd_probe(4, __NR_faccessat); }']),
        'P48 pass-through probe stubs')
    return ok

def do_p49_two_slot(root):
    """P49: P48 pass-through (no hook logic) still crashed -> the killer is
    in the write/forward machinery itself. Four suspects: vend-table values
    (147/221/281), C-ABI forward to saved originals (79/48), pt_regs frame
    recovery, or a vendor watchdog on the three monitored slots. Two-slot
    isolation: install ONLY newfstatat(79) and faccessat(48) - both REAL
    C-ABI functions, no vendor thunk, no vend dependency. The vend resolution
    block still PRINTS ksu_real_* at init (values only, no writes).
    Survive  => machinery sound, culprit in vend values or the monitored
               slots (vendor watchdog);
    crash   => the frame recovery / C-ABI forward itself is broken."""
    J = chr(10)
    ok = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['        for (i = 0; i < 5; i++) {',
                 '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',
                 '            pr_info("y7s P46: slot %d -> stub %pS readback=0x%lx' + chr(92) + 'n",',
                 '                stub_nrs[i], stub_fns[i],',
                 '                (unsigned long)READ_ONCE(ksu_syscall_table[stub_nrs[i]]));',
                 '        }']),
        J.join(['        /* y7s-adapt P49: two-slot isolation - only newfstatat(79) and',
                 '         * faccessat(48), both REAL functions. Vend values are',
                 '         * printed above but the three monitored slots stay',
                 '         * untouched this build. */',
                 '        for (i = 3; i < 5; i++) {',
                 '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',
                 '            pr_info("y7s P49: slot %d -> stub %pS readback=0x%lx' + chr(92) + 'n",',
                 '                stub_nrs[i], stub_fns[i],',
                 '                (unsigned long)READ_ONCE(ksu_syscall_table[stub_nrs[i]]));',
                 '        }']),
        'P49 two-slot isolation (79/48 only)')
    return ok


def do_p50_sp_frame(root):
    """P50: the boot34 crash dump closes the case - pc at
    ldr x0,[x8,#0x3ec0] with x8=0, where x8 came from
    [current+0x28]+0x3ec0 (donor headers' task_pt_regs(current)):
    the VENDOR task_struct has a different layout, so the module read a
    wrong field (0) and dereferenced it. Donor-derived structure offsets
    are poison on this kernel. Fix: recover the frame the way the vendor
    thunk itself does - at el0_svc the frame is AT sp (the thunk loads
    args with ldp x0,x1,[sp]). A naked shim moves sp into x2 before any
    prologue can touch it and tail-jumps to the C helper."""
    J = chr(10)
    ok = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['/* y7s-adapt P48 DIAGNOSTIC: pass-through stubs - no hook logic,',
                 ' * only forwarding + a per-slot call counter (first 3 calls). */',
                 'static int ksu_fwd_probe_seen[5];',
                 'static long __nocfi ksu_fwd_probe(int idx, int nr)',
                 '{',
                 '    if (idx >= 0 && idx < 5 && ksu_fwd_probe_seen[idx] < 3) {',
                 '        ksu_fwd_probe_seen[idx]++;',
                 '        pr_info("y7s P48: fwd probe slot %d nr=%d call #%d' + chr(92) + 'n",',
                 '            idx, nr, ksu_fwd_probe_seen[idx]);',
                 '    }',
                 '    return ksu_call_saved_syscall(nr, task_pt_regs(current));',
                 '}',
                 'static long __nocfi ksu_stub_setresuid(const struct pt_regs *unused)',
                 '    { return ksu_fwd_probe(0, __NR_setresuid); }',
                 'static long __nocfi ksu_stub_execve(const struct pt_regs *unused)',
                 '    { return ksu_fwd_probe(1, __NR_execve); }',
                 'static long __nocfi ksu_stub_execveat(const struct pt_regs *unused)',
                 '    { return ksu_fwd_probe(2, __NR_execveat); }',
                 'static long __nocfi ksu_stub_newfstatat(const struct pt_regs *unused)',
                 '    { return ksu_fwd_probe(3, __NR_newfstatat); }',
                 'static long __nocfi ksu_stub_faccessat(const struct pt_regs *unused)',
                 '    { return ksu_fwd_probe(4, __NR_faccessat); }']),
        J.join(['/* y7s-adapt P50: [current+0x28] is NOT the stack on the vendor',
                 ' * task_struct (donor headers lie) - recover the frame from sp,',
                 ' * exactly like the vendor thunk loads args: ldp x0,x1,[sp]. */',
                 'static int ksu_fwd_probe_seen[5];',
                 'static long __nocfi ksu_fwd_probe_c(int idx, int nr, struct pt_regs *regs)',
                 '{',
                 '    if (idx >= 0 && idx < 5 && ksu_fwd_probe_seen[idx] < 3) {',
                 '        ksu_fwd_probe_seen[idx]++;',
                 '        pr_info("y7s P50: fwd slot %d nr=%d call #%d regs=0x%lx' + chr(92) + 'n",',
                 '            idx, nr, ksu_fwd_probe_seen[idx], (unsigned long)regs);',
                 '    }',
                 '    return ksu_call_saved_syscall(nr, regs);',
                 '}',
                 '__attribute__((naked)) static void ksu_stub_setresuid(void)',
                 '{',
                 '    asm volatile("mov x2, sp' + chr(92) + 'n' + chr(92) + 'tmov x1, #147' + chr(92) + 'n' + chr(92) + 'tmov x0, #0' + chr(92) + 'n' + chr(92) + 'tb ksu_fwd_probe_c");',
                 '}',
                 '__attribute__((naked)) static void ksu_stub_execve(void)',
                 '{',
                 '    asm volatile("mov x2, sp' + chr(92) + 'n' + chr(92) + 'tmov x1, #221' + chr(92) + 'n' + chr(92) + 'tmov x0, #1' + chr(92) + 'n' + chr(92) + 'tb ksu_fwd_probe_c");',
                 '}',
                 '__attribute__((naked)) static void ksu_stub_execveat(void)',
                 '{',
                 '    asm volatile("mov x2, sp' + chr(92) + 'n' + chr(92) + 'tmov x1, #281' + chr(92) + 'n' + chr(92) + 'tmov x0, #2' + chr(92) + 'n' + chr(92) + 'tb ksu_fwd_probe_c");',
                 '}',
                 '__attribute__((naked)) static void ksu_stub_newfstatat(void)',
                 '{',
                 '    asm volatile("mov x2, sp' + chr(92) + 'n' + chr(92) + 'tmov x1, #79' + chr(92) + 'n' + chr(92) + 'tmov x0, #3' + chr(92) + 'n' + chr(92) + 'tb ksu_fwd_probe_c");',
                 '}',
                 '__attribute__((naked)) static void ksu_stub_faccessat(void)',
                 '{',
                 '    asm volatile("mov x2, sp' + chr(92) + 'n' + chr(92) + 'tmov x1, #48' + chr(92) + 'n' + chr(92) + 'tmov x0, #4' + chr(92) + 'n' + chr(92) + 'tb ksu_fwd_probe_c");',
                 '}']),
        'P50 naked shims recover frame from sp')
    ok2 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        'static long (*const stub_fns[5])(const struct pt_regs *) = {',
        'static void (*const stub_fns[5])(void) = {',
        'P50a stub_fns type to void(void)')
    return ok and ok2


def do_p51_used_attr(root):
    """P51: llvm-nm -u on the P50 module shows ksu_fwd_probe_c as an
    UNDEFINED symbol - the naked shims reference it only from inline asm,
    which the compiler does not count as a use, so the static helper was
    dead-code-eliminated and the module loader rejects the .ko with a
    silent -ENOENT (unknown symbol). Mark it used (and not inlined away)."""
    ok = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        'static long __nocfi ksu_fwd_probe_c(int idx, int nr, struct pt_regs *regs)',
        '__attribute__((used)) static long __nocfi ksu_fwd_probe_c(int idx, int nr, struct pt_regs *regs)',
        'P51 used attribute on the asm-referenced helper')
    return ok


def do_p52_real_hooks(root):
    """P52: with the frame recovery and forward machinery proven live
    (boot35: probe prints with real pt_regs pointers, device stable with
    stat flowing through the shims), swap the pass-through for the REAL
    upstream hook chain (ksu_hook_* -> handlers -> bridge -> saved
    syscall) and install all five slots. Known risk: upstream handlers
    use donor task_struct offsets (current_cred etc.) - if that bites,
    the pstore forensics channel names the faulting line."""
    J = chr(10)
    ok = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['__attribute__((used)) static long __nocfi ksu_fwd_probe_c(int idx, int nr, struct pt_regs *regs)',
                 '{',
                 '    if (idx >= 0 && idx < 5 && ksu_fwd_probe_seen[idx] < 3) {',
                 '        ksu_fwd_probe_seen[idx]++;',
                 '        pr_info("y7s P50: fwd slot %d nr=%d call #%d regs=0x%lx' + chr(92) + 'n",',
                 '            idx, nr, ksu_fwd_probe_seen[idx], (unsigned long)regs);',
                 '    }',
                 '    return ksu_call_saved_syscall(nr, regs);',
                 '}']),
        J.join(['__attribute__((used)) static long __nocfi ksu_hook_entry_c(int idx, int nr, struct pt_regs *regs)',
                 '{',
                 '    if (idx >= 0 && idx < 5 && ksu_fwd_probe_seen[idx] < 3) {',
                 '        ksu_fwd_probe_seen[idx]++;',
                 '        pr_info("y7s P52: hook slot %d nr=%d call #%d regs=0x%lx' + chr(92) + 'n",',
                 '            idx, nr, ksu_fwd_probe_seen[idx], (unsigned long)regs);',
                 '    }',
                 '    switch (idx) {',
                 '    case 0: return ksu_hook_setresuid(nr, regs);',
                 '    case 1: return ksu_hook_execve(nr, regs);',
                 '    case 2: return ksu_hook_execveat(nr, regs);',
                 '    case 3: return ksu_hook_newfstatat(nr, regs);',
                 '    case 4: return ksu_hook_faccessat(nr, regs);',
                 '    }',
                 '    return ksu_call_saved_syscall(nr, regs);',
                 '}']),
        'P52a real hook entry dispatcher')
    ok2 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        'b ksu_fwd_probe_c',
        'b ksu_hook_entry_c',
        'P52b shims target the hook entry',
        count=5)
    ok3 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        J.join(['        /* y7s-adapt P49: two-slot isolation - only newfstatat(79) and',
                 '         * faccessat(48), both REAL functions. Vend values are',
                 '         * printed above but the three monitored slots stay',
                 '         * untouched this build. */',
                 '        for (i = 3; i < 5; i++) {',
                 '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',
                 '            pr_info("y7s P49: slot %d -> stub %pS readback=0x%lx' + chr(92) + 'n",',
                 '                stub_nrs[i], stub_fns[i],',
                 '                (unsigned long)READ_ONCE(ksu_syscall_table[stub_nrs[i]]));',
                 '        }']),
        J.join(['        for (i = 0; i < 5; i++) {',
                 '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',
                 '            pr_info("y7s P52: slot %d -> stub %pS readback=0x%lx' + chr(92) + 'n",',
                 '                stub_nrs[i], stub_fns[i],',
                 '                (unsigned long)READ_ONCE(ksu_syscall_table[stub_nrs[i]]));',
                 '        }']),
        'P52c full five-slot install')
    return ok and ok2 and ok3


def do_p53_sucompat_saved(root):
    """P53: P52 crash autopsy (boot36) - 62-deep recursion: the sucompat
    handlers end with `return ksu_syscall_table[orig_nr](regs);` which
    calls OUR OWN STUB -> hook -> handler -> ... -> kernel stack overflow.
    P41b fixed the bridge's four table calls but missed sucompat.c's five.
    Route them all through the saved originals."""
    J = chr(10)
    ok = patch_file(
        root, 'feature/sucompat.c',
        'ksu_syscall_table[orig_nr](regs)',
        'ksu_call_saved_syscall(orig_nr, regs)',
        'P53a sucompat table calls -> saved originals',
        count=5)
    ok2 = patch_file(
        root, 'feature/sucompat.c',
        '#include <linux/ptrace.h>',
        J.join(['#include <linux/ptrace.h>',
                 '/* y7s-adapt P53: route original syscalls through the saved copy. */',
                 'extern long ksu_call_saved_syscall(int nr, const struct pt_regs *regs);']),
        'P53b extern for the saved-syscall helper')
    return ok and ok2


def do_p54_no_sighand(root):
    """P54: crash boot37 autopsy - _raw_spin_lock_irq faulted at 0x808
    called from ksu_hook_setresuid: `spin_lock_irq(&current->sighand->siglock)`
    read a wrong task_struct field (donor layout differs, same disease as
    P50). sighand/seccomp only serve the seccomp-reboot soft-reset cache
    and the tracepoint backend - we are on the direct-table backend and
    the manager detection runs on ksu_install_fd alone. Bypass both."""
    J = chr(10)
    ok = patch_file(
        root, 'hook/setuid_hook.c',
        J.join(['        spin_lock_irq(&current->sighand->siglock);',
                 '        ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);',
                 '        ksu_set_task_tracepoint_flag(current);',
                 '        spin_unlock_irq(&current->sighand->siglock);',
                 '',
                 '        ksu_install_fd();']),
        J.join(['        /* y7s-adapt P54: vendor task_struct layout differs - the',
                 '         * sighand/seccomp block produced a wild spinlock',
                 '         * (boot37: _raw_spin_lock_irq at 0x808). It only serves',
                 '         * the soft-reboot seccomp cache - bypassed. */',
                 '        ksu_install_fd();']),
        'P54a bypass manager-path sighand block')
    ok2 = patch_file(
        root, 'hook/setuid_hook.c',
        J.join(['    if (ksu_is_allow_uid_for_current(new_uid)) {',
                 '        if (current->seccomp.mode == SECCOMP_MODE_FILTER && current->seccomp.filter) {',
                 '            spin_lock_irq(&current->sighand->siglock);',
                 '            ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);',
                 '            spin_unlock_irq(&current->sighand->siglock);',
                 '        }',
                 '        ksu_set_task_tracepoint_flag(current);',
                 '    } else {',
                 '        ksu_clear_task_tracepoint_flag_if_needed(current);',
                 '    }']),
        J.join(['    /* y7s-adapt P54: same task_struct layout disease - the',
                 '     * seccomp/tracepoint flags are bypassed; umount handling',
                 '     * stays. */']),
        'P54b bypass allow-uid sighand/seccomp block')
    return ok and ok2

def do_p55_preflight(root):
    """P55: pre-flight audit + known-mine removal before arming hooks.

    Evidence-driven:
    (1) app_profile.c apply tail still contains the P54-class mines on
        the su-grant path: disable_seccomp() locks current->sighand->
        siglock (fatal wild lock, boot37), and for_each_thread walks
        signal->thread_head while writing thread flags via task->stack
        (P50 class). The direct-table backend needs neither - remove both.
    (2) [P56 revision] The vendor fork REORDERED task_struct (donor
        tasks@0x490 vs device 0x508 = +0x78; donor cred@0x730 vs device
        0x640 = -0xF0 - the deltas are NOT uniform, per-field), so the
        P55 range-gate read garbage at donor offsets and parked the
        module INERT on every load (boot38/39: rc=0, zero P42, manager
        'not working'). After (1) no acceptance-critical path derefs
        task_struct fields any more, so the init block is now
        REPORT-ONLY: signature-scan derives the device-true comm/pid
        offsets, prints the whole layout picture, proceeds ARMED."""
    J = chr(10)
    ok = patch_file(
        root, 'policy/app_profile.c',
        J.join(['    disable_seccomp();',
                '',
                '    if (profile->flags & FLAG_KSU_NO_NEW_PRIVS) {',
                '        set_thread_flag(TIF_KSU_DISABLE_ESCAPE_WITH_ROOT);',
                '    }',
                '',
                '    for_each_thread (p, t) {',
                '        ksu_set_task_tracepoint_flag(t);',
                '    }']),
        J.join(['    /* y7s-adapt P55: P54-class layout mines on the su-grant path -',
                '     * disable_seccomp() locks current->sighand->siglock (fatal',
                '     * wild lock, boot37); for_each_thread walks signal->thread_head',
                '     * and writes thread flags via task->stack (P50 class). The',
                '     * direct-table backend needs neither - both removed. */']),
        'P55a remove su-grant sighand/thread mines')
    ok2 = patch_file(
        root, 'core/init.c',
        J.join(['#ifdef MODULE',
                '    ksu_late_loaded = (current->pid != 1);']),
        J.join(['#ifdef MODULE',
                '    /* y7s-adapt P56: runtime layout report + device-true offset',
                '     * derivation. The vendor fork REORDERED task_struct (donor',
                '     * tasks@0x490 vs device 0x508 = +0x78; donor cred@0x730 vs',
                '     * device 0x640 = -0xF0 - deltas are not uniform, per-field),',
                '     * so the P55 range-gate at donor offsets read garbage and',
                '     * parked the module inert on every load. After P55a removed',
                '     * the sighand/thread mines no acceptance-critical path',
                '     * derefs task_struct fields any more - REPORT-ONLY:',
                '     * signature-scan the device-true comm/pid offsets, print',
                '     * the whole layout picture, proceed ARMED. */',
                '    {',
                '        unsigned char *tsk = (unsigned char *)current;',
                '        int o_comm = -1, o_pid = -1, i;',
                '        pr_info("y7s P56: task=%px donor{pid=%d comm=%.16s fs=%px files=%px gl=%px sighand=%px}\\n",',
                '                current, current->pid, current->comm, current->fs,',
                '                current->files, current->group_leader, current->sighand);',
                '        for (i = 0x100; i < 0xB00; i += 4) {',
                '            if (*(unsigned int *)(tsk + i) == 0x6d736e69U &&',
                '                (*(unsigned int *)(tsk + i + 4) & 0xffffffU) == 0x00646fU) {',
                '                o_comm = i;',
                '                break;',
                '            }',
                '        }',
                '        if (o_comm >= 0) {',
                '            pr_info("y7s P56: comm@device=0x%x (donor 0x738, delta %+d)\\n",',
                '                    o_comm, o_comm - 0x738);',
                '            for (i = (o_comm > 0x200 ? o_comm - 0x200 : 0x40); i <= o_comm - 8; i += 4) {',
                '                int a = *(int *)(tsk + i);',
                '                int b = *(int *)(tsk + i + 4);',
                '                if (a > 1 && a == b && a < 4194304) {',
                '                    o_pid = i;',
                '                    break;',
                '                }',
                '            }',
                '            if (o_pid >= 0)',
                '                pr_info("y7s P56: pid==tgid@device=0x%x (donor 0x590) val=%d\\n",',
                '                        o_pid, *(int *)(tsk + o_pid));',
                '            else',
                '                pr_info("y7s P56: pid==tgid pair not found near comm\\n");',
                '        } else {',
                '            pr_info("y7s P56: comm signature not found (not insmod?)\\n");',
                '        }',
                '        pr_info("y7s P56: proceeding ARMED (layout report only)\\n");',
                '    }',
                '    ksu_late_loaded = (current->pid != 1);']),
        'P56b init runtime layout report (report-only, proceed armed)')
    return ok and ok2

def do_p57_dev_uid_gates(root):
    """P57: every uid gate read current_uid() through the DONOR task_struct
    cred offset (0x730) while the vendor layout has cred at 0x640 - so
    is_manager() was ALWAYS false and every ioctl perm check denied
    (boot71: fd installed into the manager, ksud GRANT_ROOT denied,
    UI 'not working'). Fix: device-true cred reader (P36-proven anchor
    task+0x640, cred head matches donor) used by manager_identity.h,
    perm.c, sucompat.c and the dispatch audit/print paths."""
    J = chr(10)
    helper_hdr = J.join([
        '',
        '/* y7s-adapt P57: the vendor fork REORDERED task_struct (device',
        ' * cred@0x640, donor 0x730) - donor-compiled current_cred() reads the',
        ' * wrong task slot, so is_manager() was ALWAYS false and every ioctl',
        ' * perm check denied (ksud GRANT_ROOT -> manager "not working").',
        ' * Device-true cred pointer anchor: task+0x640 (P36-proven via the',
        ' * pid1 repair); cred head matches donor (P36 gid@+8 verified). */',
        'static inline const struct cred *y7s_dev_cred(void)',
        '{',
        '    const struct cred *y7s_c = *(const struct cred **)((const char *)current + 0x640UL);',
        '    if ((unsigned long)y7s_c >= 0xffffff8000000000UL)',
        '        return y7s_c;',
        '    return NULL;',
        '}',
        '',
        'static inline uid_t y7s_dev_uid(void)',
        '{',
        '    const struct cred *y7s_c = y7s_dev_cred();',
        '    if (y7s_c)',
        '        return y7s_c->uid.val;',
        '    return current_uid().val;',
        '}',
        '',
        'static inline uid_t y7s_dev_euid(void)',
        '{',
        '    const struct cred *y7s_c = y7s_dev_cred();',
        '    if (y7s_c)',
        '        return y7s_c->euid.val;',
        '    return current_euid().val;',
        '}',
        ''])
    ok = patch_file(
        root, 'manager/manager_identity.h',
        '#define KSU_PER_USER_RANGE 100000',
        '#define KSU_PER_USER_RANGE 100000' + helper_hdr,
        'P57a device-true cred helper into manager_identity.h')
    ok2 = patch_file(
        root, 'manager/manager_identity.h',
        '    return unlikely(ksu_manager_appid == current_uid().val % KSU_PER_USER_RANGE);',
        '    return unlikely(ksu_manager_appid == y7s_dev_uid() % KSU_PER_USER_RANGE);',
        'P57b is_manager uses device-true uid')
    ok3 = patch_file(
        root, 'supercall/perm.c',
        'current_uid().val',
        'y7s_dev_uid()',
        'P57c perm.c uid gates use device-true uid', count=3)
    helper_su = J.join(helper_hdr.split(J)[1:22])
    ok4 = patch_file(
        root, 'feature/sucompat.c',
        'long ksu_handle_faccessat_sucompat(int orig_nr, struct pt_regs *regs)',
        J.join(['/* y7s-adapt P57: sucompat uid gates need the device-true cred',
                ' * read (see manager_identity.h P57a). */',
                helper_su,
                'long ksu_handle_faccessat_sucompat(int orig_nr, struct pt_regs *regs)']),
        'P57d sucompat gets a local cred helper')
    ok5 = patch_file(
        root, 'feature/sucompat.c',
        'ksu_is_allow_uid_for_current(current_uid().val)',
        'ksu_is_allow_uid_for_current(y7s_dev_uid())',
        'P57e sucompat gates use device-true uid', count=3)
    ok6 = patch_file(
        root, 'supercall/dispatch.c',
        '    __u32 audit_uid = current_uid().val;',
        '    __u32 audit_uid = y7s_dev_uid();',
        'P57f do_grant_root audit uid')
    ok7 = patch_file(
        root, 'supercall/dispatch.c',
        '    __u32 audit_euid = current_euid().val;',
        '    __u32 audit_euid = y7s_dev_euid();',
        'P57g do_grant_root audit euid')
    ok8 = patch_file(
        root, 'supercall/dispatch.c',
        'cmd, current_uid().val);',
        'cmd, y7s_dev_uid());',
        'P57h dispatch ioctl logs use device-true uid', count=2)
    return ok and ok2 and ok3 and ok4 and ok5 and ok6 and ok7 and ok8

def do_p58_su_basename(root):
    """P58: the vendor anti-root execve hook denies ANY path ending in "/su"
    BEFORE path lookup (EPERM), so Java's execvp (which tries /sbin/su first)
    dies before ever reaching /system/bin/su - our exact-path redirect never
    fired. Match any "su" basename instead, intercept at the FIRST candidate,
    and print the gate verdict (uid + allow) for the record. The gate is
    moved after the match so every su-ish exec leaves a diagnostic line."""
    J = chr(10)
    ok = patch_file(
        root, 'feature/sucompat.c',
        J.join(['    if (!ksu_is_allow_uid_for_current(y7s_dev_uid()))',
                '        goto do_orig_execve;']),
        J.join(['    /* y7s-adapt P58: gate moved below the su-basename match',
                '     * so every su-ish exec leaves a diagnostic print. */']),
        'P58a lift early gate in execve sucompat')
    ok2 = patch_file(
        root, 'feature/sucompat.c',
        J.join(['    if (likely(memcmp(path, su_path, sizeof(su_path))))',
                '        goto do_orig_execve;',
                '',
                '    pr_info("sys_execve su found\\n");']),
        J.join(['    /* y7s-adapt P58: the vendor anti-root execve hook denies',
                '     * ANY path ending in "/su" BEFORE lookup (EPERM), so',
                '     * Java execvp dies at /sbin/su and never reaches',
                '     * /system/bin/su - match every "su" basename and redirect',
                '     * at the first candidate. Gate + diagnostic here. */',
                '    {',
                '        size_t y7s_len = strlen(path);',
                '        int y7s_allow;',
                '        if (y7s_len < 2 || strcmp(path + y7s_len - 2, "su") ||',
                '            (y7s_len > 2 && path[y7s_len - 3] != \'/\'))',
                '            goto do_orig_execve;',
                '        y7s_allow = ksu_is_allow_uid_for_current(y7s_dev_uid());',
                '        pr_info("y7s P58: su-basename path=%s uid=%d allow=%d\\n",',
                '                path, y7s_dev_uid(), y7s_allow);',
                '        if (!y7s_allow)',
                '            goto do_orig_execve;',
                '    }',
                '',
                '    pr_info("sys_execve su found\\n");']),
        'P58b su-basename match + gate diagnostic')
    return ok and ok2

def do_p59_exec_redirect_saved(root):
    """P59: the sucompat exec redirect calls the LIVE syscall table entry
    (ksu_syscall_table == the real table, hook installed INTO it), so it
    recursed into our own stub (slot 281) until the kernel stack starved
    and the epilogue ldp faulted (pstore: ksu_handle_execve_sucompat
    +0x1c, mrdump die chain, boot73). P53 fixed five ksu_syscall_table
    [orig_nr] sites but this one uses a literal index and was missed.
    Route it through the saved-original helper."""
    ok = patch_file(
        root, 'feature/sucompat.c',
        '    ret = ksu_syscall_table[__NR_execveat](regs);',
        '    /* y7s-adapt P59: must NOT touch the live table (holds our stub) */'
        + chr(10) + '    ret = ksu_call_saved_syscall(__NR_execveat, regs);',
        'P59 exec redirect via saved original')
    return ok

def do_p60_strip_escape_mines(root):
    """P60: the sucompat redirect still crashed the kernel (manager's su
    probe, boot75) after P59. The remaining never-live-tested code inside
    the redirect writes DONOR cred deep fields whose device offsets are
    UNVERIFIED (cred->security via selinux_cred, cred->group_info) and
    walks user pointers (sulog capture/emit). Strip all four - they are
    already-recorded degraded features (sepolicy triple / groups), zero
    cost for the acceptance; the redirect only needs the cred HEAD which
    the P36 repair proved device-true."""
    J = chr(10)
    ok = patch_file(
        root, 'feature/sucompat.c',
        '    pending_sucompat = ksu_sulog_capture_sucompat(*filename_user, argv_user, GFP_KERNEL);',
        '    /* y7s-adapt P60: sulog capture stripped (user-ptr walk, untested) */'
        + J + '    (void)pending_sucompat;',
        'P60a strip sulog capture')
    ok2 = patch_file(
        root, 'feature/sucompat.c',
        '    ksu_sulog_emit_pending(pending_sucompat, ret, GFP_KERNEL);',
        '    /* y7s-adapt P60: sulog emit stripped */',
        'P60b strip sulog emit')
    ok3 = patch_file(
        root, 'selinux/selinux.c',
        '    tsec = selinux_cred(cred);',
        '    /* y7s-adapt P60c: vendor cred layout unverified beyond the head -'
        + J + '     * cred->security deref/write is a wild-write risk; sepolicy is'
        + J + '     * degraded on this device anyway (no ksu domain). Neutered. */'
        + J + '    return -1;',
        'P60c neuter selinux domain transition')
    ok4 = patch_file(
        root, 'policy/app_profile.c',
        '    setup_groups(profile, cred);',
        '    /* y7s-adapt P60: cred->group_info write stripped (deep-field risk) */',
        'P60d strip setup_groups')
    return ok and ok2 and ok3 and ok4


def do_p61_runtime_bisect(root):
    """P61: turn boot-bound bisection into a single-boot one. The su redirect
    keeps crashing and every crash costs a reboot, so add (a) a runtime switch
    `y7s_mode` writable through /sys/module/kernelsu/parameters/y7s_mode and
    (b) six pr_info stage beacons. Mode 0 = passthrough, 1 = escape creds only
    (skip the re-exec), 2 = full redirect. Three experiments per boot, and the
    pstore console log (readable without root now) names the exact stage that
    died."""
    J = chr(10)
    def blk(*lines):
        return J.join(lines)

    par = blk(
        '#include "sulog/event.h"',
        '#include "ksu.h"',
        '',
        '#include <linux/moduleparam.h>',
        '/* y7s-adapt P61: runtime bisect switch (see do_p61 in tools/ksu_414_patch.py).',
        ' * 0 = passthrough, 1 = escape creds only, 2 = full redirect. */',
        'static int y7s_mode = 0;',
        'module_param(y7s_mode, int, 0644);',
        'MODULE_PARM_DESC(y7s_mode, "y7s-adapt: 0=passthrough 1=escape-only 2=full");',
        '')
    ok0 = patch_file(root, 'feature/sucompat.c',
                     '#include "sulog/event.h"' + J + '#include "ksu.h"' + J,
                     par, 'P61a runtime mode switch')

    ok1 = patch_file(root, 'feature/sucompat.c',
                     '    pr_info("sys_execve su found' + chr(92) + 'n");',
                     blk('    if (y7s_mode == 0) {',
                         '        pr_info("y7s P61 m0 passthrough mode' + chr(92) + 'n");',
                         '        goto do_orig_execve;',
                         '    }',
                         '    pr_info("sys_execve su found' + chr(92) + 'n");'),
                     'P61b mode0 gate + m0 beacon')

    ok2 = patch_file(root, 'feature/sucompat.c',
                     '    tmp_fd = get_unused_fd_flags(O_CLOEXEC);',
                     blk('    pr_info("y7s P61 m1 fdalloc mode=%d' + chr(92) + 'n", y7s_mode);',
                         '    tmp_fd = get_unused_fd_flags(O_CLOEXEC);'),
                     'P61c m1 beacon')

    ok3 = patch_file(root, 'feature/sucompat.c',
                     '    fd_install(tmp_fd, ksud_file);',
                     blk('    fd_install(tmp_fd, ksud_file);',
                         '    pr_info("y7s P61 m2 fddone fd=%d' + chr(92) + 'n", tmp_fd);'),
                     'P61d m2 beacon')

    ok4 = patch_file(root, 'feature/sucompat.c',
                     '    ret = escape_with_root_profile();',
                     blk('    pr_info("y7s P61 m3 pre-escape mode=%d' + chr(92) + 'n", y7s_mode);',
                         '    ret = escape_with_root_profile();'),
                     'P61e m3 beacon')

    ok5 = patch_file(root, 'feature/sucompat.c',
                     '        pr_err("escape_with_root_profile failed: %ld' + chr(92) + 'n", ret);',
                     blk('        pr_err("escape_with_root_profile failed: %ld' + chr(92) + 'n", ret);',
                         '        pr_info("y7s P61 m4 escape-fail ret=%ld' + chr(92) + 'n", ret);'),
                     'P61f m4 beacon')

    ok6 = patch_file(root, 'feature/sucompat.c',
                     '    /* y7s-adapt P59: must NOT touch the live table (holds our stub) */',
                     blk('    pr_info("y7s P61 m5 post-escape mode=%d ret=%ld' + chr(92) + 'n", y7s_mode, ret);',
                         '    if (y7s_mode == 1) {',
                         '        pr_info("y7s P61 m5b mode1 restore regs, skip re-exec' + chr(92) + 'n");',
                         '        ksu_close_fd(tmp_fd);',
                         '        PT_REGS_SYSCALL_PARM1(regs) = orig_regs[0];',
                         '        regs->__PT_PARM2_REG = orig_regs[1];',
                         '        regs->__PT_PARM3_REG = orig_regs[2];',
                         '        regs->__PT_SYSCALL_PARM4_REG = orig_regs[3];',
                         '        regs->__PT_PARM5_REG = orig_regs[4];',
                         '        return ksu_call_saved_syscall(orig_nr, regs);',
                         '    }',
                         '    /* y7s-adapt P59: must NOT touch the live table (holds our stub) */'),
                     'P61g mode1 gate + m5 beacon')

    ok7 = patch_file(root, 'feature/sucompat.c',
                     '    return ret;' + J + J + 'do_orig_execve:',
                     blk('    pr_info("y7s P61 m6 re-exec ret=%ld' + chr(92) + 'n", ret);',
                         '    return ret;') + J + J + 'do_orig_execve:',
                     'P61h m6 beacon')
    return ok0 and ok1 and ok2 and ok3 and ok4 and ok5 and ok6 and ok7


def do_p62_restore_domain(root):
    """P62: restore the P60c-neutered SELinux domain transition, and add the
    PD2157-style permissive_map degrade for a policy without u:r:ksu:s0.

    Device-true offsets (all cross-verified on kernel/vmlinux_y7s_A11.elf
    via IDA + donor DWARF, see notes/AGENTLOG-P62-20261128.md):
      - struct cred.security @ +0x78: donor DWARF == G4 device-measured
        layout == the device's own cred_has_capability deref
        (*(u32 *)(*(u64 *)(cred + 0x78) + 4) == tsec->sid); uid@+4/gid@+8/
        euid@+0x14 match the P36 device anchors.
      - struct task_security_struct.sid @ +4 (cred_has_capability, device).
      - selinux_state @ 0xffffff80097eebf8 (device sel_write_load passes it
        as avc_has_perm's 1st arg; also slow_avc_audit/avc_has_perm_noaudit).
        state->ss @ +24 and state->avc @ +16 (security_compute_av /
        avc_has_perm decompiles); policydb embedded @ ss+8
        (context_struct_compute_av's 1st arg).
      - policydb.p_types.table @ +56 (device string_to_context_struct calls
        hashtab_search(policydb + 56)); policydb.permissive_map @ +448
        (device security_compute_av calls ebitmap_get_bit(ss + 456) with the
        policydb base at ss+8). Donor (android-4.14) ss headers assert-equal:
        tools/p62_offsets_probe.c passes every one of these as _Static_assert.
      - ebitmap: 384-bit nodes (EBITMAP_UNIT_NUMS=6, maps@+8, startbit@+56);
        hashtab {htable@0, size@8, hash_value@16, keycmp@24} and node
        {key@0, datum@8, next@16} (hashtab_search decompile); type_datum
        {value@0, bounds@4, primary@8, attribute@9} (string_to_context_struct
        rejects type_datum+9 attributes, reads value@0).

    Degrade (PD2157 docs/05 + src/xpad_perm4.c): stock vivo policy has no
    u:r:ksu:s0, so the transition keeps failing and the escaped uid0 process
    stays in shell/untrusted_app. Arm the fallback synchronously at module
    init: set the permissive_map bits for shell/untrusted_app(_25/_27/_29)/
    platform_app/priv_app (+su if present), publish-last node insertion
    (safe vs concurrent lock-free readers). If the policy somehow HAS the
    ksu domain, the transition is primary and no bits are set.

    P62f flips the P61 y7s_mode default to 2 (full chain armed): mode 0
    stability was proven in boot78 (P61); the P62 experiment is the armed
    chain, beacons m0..m6 name the crash stage in pstore."""
    J = chr(10)
    NL = chr(92) + 'n'  # C 字符串里的 \n 字面量

    # P62a: Kbuild - donor ss 头（policydb.h/ebitmap.h/hashtab.h）进 include 路径
    ok0 = patch_file(
        root, 'Kbuild',
        'ccflags-y += -I$(srctree)/security/selinux -I$(srctree)/security/selinux/include' + J,
        'ccflags-y += -I$(srctree)/security/selinux -I$(srctree)/security/selinux/include' + J
        + '# y7s-adapt P62: donor android-4.14 ss 头与设备逐点一致（p62_offsets.c 断言），' + J
        + '# permissive_map 降级按 PD2157 docs/05 走 policydb 内部结构。' + J
        + 'ccflags-y += -I$(srctree)/security/selinux/ss' + J,
        'P62a Kbuild ss include')

    # P62b: koreloc 表加 selinux_state（数据符号，kallsyms 查不到）
    ok1 = patch_file(
        root, 'infra/symbol_resolver.c',
        '    { "selinux_enforcing", 0xffffff80097eebf9UL },      /* P34: selinux_state.enforcing bool@state+1；旧 0x9951f54=__initdata 副本已废 */' + J,
        '    { "selinux_enforcing", 0xffffff80097eebf9UL },      /* P34: selinux_state.enforcing bool@state+1；旧 0x9951f54=__initdata 副本已废 */' + J
        + '    { "selinux_state", 0xffffff80097eebf8UL },      /* y7s-adapt P62: 设备 sel_write_load 的 avc_has_perm 首参实证；ss@+0x18 */' + J,
        'P62b koreloc selinux_state')

    # P62c: transive 恢复 —— P60c 的 return -1 换成真实现（+BUILD_BUG_ON 护栏）
    ok2 = patch_file(
        root, 'selinux/selinux.c',
        '    /* y7s-adapt P60c: vendor cred layout unverified beyond the head -' + J
        + '     * cred->security deref/write is a wild-write risk; sepolicy is' + J
        + '     * degraded on this device anyway (no ksu domain). Neutered. */' + J
        + '    return -1;',
        '    /* y7s-adapt P62: cred->security == +0x78 is device-true three ways -' + J
        + '     * donor DWARF, the G4 device-measured layout, and the device\'s own' + J
        + '     * cred_has_capability deref (tsec->sid @ security+4). The P60c' + J
        + '     * "unverified layout" premise is void; restore the transition.' + J
        + '     * The BUILD_BUG_ON below keeps future donor/device drift fail-loud. */' + J
        + '    BUILD_BUG_ON(offsetof(struct cred, security) != 0x78);' + J
        + '    tsec = selinux_cred(cred);',
        'P62c restore transive_to_domain')

    # P62d: selinux.c 追加 permissive_map 降级实现
    p62_append = J.join([
        '',
        '/* ---- y7s-adapt P62 (begin): PD2157-style permissive_map degrade ----',
        ' * 偏移证据链见 tools/ksu_414_patch.py do_p62_restore_domain 注释；断言集',
        ' * tools/p62_offsets_probe.c（donor ss 头与设备 IDA 逐点一致）。 */',
        '#include <linux/slab.h>',
        '#include <linux/string.h>',
        '#include "policydb.h"',
        '',
        'struct y7s_selinux_ss {',
        '\tvoid *sidtab;                    /* 设备 +0x0（security_compute_av 链，不用） */',
        '\tstruct policydb policydb;        /* 设备 +0x8 */',
        '};',
        'struct y7s_selinux_state {',
        '\tu8 _head[16];                    /* enforcing@+1(P34) checkreqprot@+2(G4) initialized@+3 */',
        '\tvoid *avc;                       /* 设备 +0x10（avc_has_perm） */',
        '\tstruct y7s_selinux_ss *ss;       /* 设备 +0x18（security_compute_av） */',
        '};',
        '',
        '/* 文件域常量断言（4.14 BUILD_BUG_ON 是 do/while，文件域不可用） */',
        'typedef char y7s_p62_assert_ss_off[1 - 2*!(offsetof(struct y7s_selinux_state, ss) == 24)];',
        'typedef char y7s_p62_assert_pdb_off[1 - 2*!(offsetof(struct y7s_selinux_ss, policydb) == 8)];',
        'typedef char y7s_p62_assert_permmap[1 - 2*!(offsetof(struct policydb, permissive_map) == 448)];',
        'typedef char y7s_p62_assert_ptypes[1 - 2*!(offsetof(struct policydb, symtab) + sizeof(struct symtab) * SYM_TYPES + offsetof(struct symtab, table) == 56)];',
        '',
        'static struct policydb *y7s_p62_policydb(void)',
        '{',
        '\tunsigned long sa = ksu_koreloc_resolve("selinux_state");',
        '\tstruct y7s_selinux_state *st;',
        '',
        '\tif (!sa)',
        '\t\treturn NULL;',
        '\tst = (struct y7s_selinux_state *)sa;',
        '\tif (!st->ss)',
        '\t\treturn NULL;',
        '\treturn &st->ss->policydb;',
        '}',
        '',
        '/* xpad_perm4 p4_set_bit 的 384-bit 节点形态：新节点 kzalloc 满初始化后才',
        ' * publish（ebitmap_get_bit 沿 next 链依赖序看到完整节点，免锁）。取舍：若',
        ' * vivo 运行期重载 policy，kzalloc 节点会被内核 kmem_cache_free 释放——',
        ' * 研究机上接受（PD2157 成品同款取舍）。 */',
        'static int y7s_p62_set_perm_bit(struct ebitmap *map, u32 value)',
        '{',
        '\tstruct ebitmap_node *n, *prev = NULL, *neu;',
        '\tu32 ofs = value % EBITMAP_SIZE;',
        '\tu32 idx = ofs / BITS_PER_LONG;',
        '\tu64 bit = 1UL << (ofs % BITS_PER_LONG);',
        '',
        '\tfor (n = map->node; n && n->startbit <= value; prev = n, n = n->next) {',
        '\t\tif (n->startbit + EBITMAP_SIZE > value) {',
        '\t\t\tn->maps[idx] |= bit;',
        '\t\t\treturn 0;',
        '\t\t}',
        '\t}',
        '\tneu = kzalloc(sizeof(*neu), GFP_KERNEL);',
        '\tif (!neu)',
        '\t\treturn -ENOMEM;',
        '\tneu->startbit = value - ofs;',
        '\tneu->maps[idx] = bit;',
        '\tneu->next = n;',
        '\tif (prev)',
        '\t\tprev->next = neu;',
        '\telse',
        '\t\tmap->node = neu;',
        '\tif (neu->startbit + EBITMAP_SIZE > map->highbit)',
        '\t\tmap->highbit = neu->startbit + EBITMAP_SIZE;',
        '\treturn 0;',
        '}',
        '',
        'static u32 y7s_p62_find_type_value(struct policydb *db, const char *name)',
        '{',
        '\tstruct hashtab *h;',
        '\tu32 i;',
        '',
        '\tif (!db || !db->p_types.table)',
        '\t\treturn 0;',
        '\th = db->p_types.table;',
        '\tfor (i = 0; i < h->size; i++) {',
        '\t\tstruct hashtab_node *node;',
        '\t\tfor (node = h->htable[i]; node; node = node->next) {',
        '\t\t\tstruct type_datum *t;',
        '\t\t\tif (!node->key || !node->datum)',
        '\t\t\t\tcontinue;',
        '\t\t\tt = (struct type_datum *)node->datum;',
        '\t\t\tif (t->attribute)',
        '\t\t\t\tcontinue;',
        '\t\t\tif (!strcmp((const char *)node->key, name))',
        '\t\t\t\treturn t->value;',
        '\t\t}',
        '\t}',
        '\treturn 0;',
        '}',
        '',
        'void y7s_p62_setup_permissive(void)',
        '{',
        '\t/* PD2157 docs/05 §6 域清单（+su/ksu 探测） */',
        '\tstatic const char *const y7s_p62_domains[] = {',
        '\t\t"shell", "untrusted_app", "untrusted_app_25",',
        '\t\t"untrusted_app_27", "untrusted_app_29",',
        '\t\t"platform_app", "priv_app", "su", "ksu",',
        '\t};',
        '\tstruct policydb *db = y7s_p62_policydb();',
        '\tu32 sid = 0;',
        '\tint err, set = 0, miss = 0, i;',
        '',
        '\tif (!db) {',
        '\t\tpr_err("y7s P62: selinux_state/policydb unresolved, permissive degrade NOT armed' + NL + '");',
        '\t\treturn;',
        '\t}',
        '\terr = security_secctx_to_secid(KERNEL_SU_CONTEXT, strlen(KERNEL_SU_CONTEXT), &sid);',
        '\tif (!err && sid) {',
        '\t\tpr_info("y7s P62: ksu domain present sid=%u, transition primary, no degrade' + NL + '", sid);',
        '\t\treturn;',
        '\t}',
        '\tpr_info("y7s P62: no ksu domain (err=%d sid=%u), arming permissive_map degrade' + NL + '", err, sid);',
        '\tfor (i = 0; i < (int)ARRAY_SIZE(y7s_p62_domains); i++) {',
        '\t\tu32 v = y7s_p62_find_type_value(db, y7s_p62_domains[i]);',
        '\t\tif (!v) {',
        '\t\t\tpr_info("y7s P62: type \'%s\' miss' + NL + '", y7s_p62_domains[i]);',
        '\t\t\tmiss++;',
        '\t\t\tcontinue;',
        '\t\t}',
        '\t\tif (y7s_p62_set_perm_bit(&db->permissive_map, v)) {',
        '\t\t\tpr_err("y7s P62: \'%s\' bit set FAILED' + NL + '", y7s_p62_domains[i]);',
        '\t\t\tmiss++;',
        '\t\t\tcontinue;',
        '\t\t}',
        '\t\tpr_info("y7s P62: permissive bit \'%s\' = %u' + NL + '", y7s_p62_domains[i], v);',
        '\t\tset++;',
        '\t}',
        '\tpr_info("y7s P62: degrade armed set=%d miss=%d highbit=%u' + NL + '",',
        '\t\tset, miss, db->permissive_map.highbit);',
        '\tif (!set)',
        '\t\tpr_err("y7s P62: NO permissive bits set - escape lands in app/shell domain unpermissive' + NL + '");',
        '}',
        '/* ---- y7s-adapt P62 (end) ---- */',
        '',
    ])
    ok3 = append_file(root, 'selinux/selinux.c', p62_append, 'P62d permissive degrade body')

    # P62e: selinux.h 原型 + core/init.c 调用点（late load 分支，setup_ksu_cred 之后）
    ok4 = patch_file(
        root, 'selinux/selinux.h',
        'void setup_selinux(const char *, struct cred *);' + J,
        'void setup_selinux(const char *, struct cred *);' + J
        + 'void y7s_p62_setup_permissive(void); /* y7s-adapt P62: permissive_map 降级 */' + J,
        'P62e1 selinux.h prototype')
    ok5 = patch_file(
        root, 'core/init.c',
        '        apply_kernelsu_rules();' + J
        + '        cache_sid();' + J
        + '        setup_ksu_cred();' + J,
        '        apply_kernelsu_rules();' + J
        + '        cache_sid();' + J
        + '        setup_ksu_cred();' + J
        + '        y7s_p62_setup_permissive(); /* y7s-adapt P62: 策略无 ksu 域时按 PD2157 docs/05 降级 */' + J,
        'P62e2 init call site')

    # P62f: P61 默认档 0 → 2（boot78 已证 mode0 稳定；P62 实验要全链武装，信标负责报崩点）
    ok6 = patch_file(
        root, 'feature/sucompat.c',
        'static int y7s_mode = 0;',
        'static int y7s_mode = 2; /* y7s-adapt P62f: 默认全链武装（mode0 稳定性 boot78 已证，m0..m6 信标报崩点） */',
        'P62f default mode 2')

    return ok0 and ok1 and ok2 and ok3 and ok4 and ok5 and ok6



def do_p63_stack_landmine(root):
    """P63: boot80 crash root-caused to userspace_stack_buffer() in
    include/util.h: it walks current_user_stack_pointer() ->
    current_pt_regs(current) -> current->stack, and the donor compiles that
    as [task+0x28]. The DEVICE task_struct is reordered (tasks@+0x508,
    cred@+0x640), so [current+0x28] reads NULL and the first deref faults at
    exactly 0x3fc8 (sucompat_common+0x2bc, pstore boot80, DWARF:
    task_stack.h:21 * asm-generic/ptrace.h:46). The live call chain is
    empty_user_path() only (ksud_user_path() has no callers). AT_EMPTY_PATH
    just needs a readable NUL in the caller's user memory - point it at the
    terminator of the ORIGINAL su path string instead of manufacturing a
    user buffer below the stack pointer."""
    J = chr(10)
    def blk(*lines):
        return J.join(lines)

    ok0 = patch_file(
        root, 'feature/sucompat.c',
        blk('static char __user *empty_user_path(void)',
            '{',
            '    return userspace_stack_buffer("", sizeof(""));',
            '}'),
        blk('static char __user *empty_user_path(const char __user *orig, long len)',
            '{',
            '    /* y7s-adapt P63: userspace_stack_buffer() walks',
            '     * current_user_stack_pointer() -> current_pt_regs(current) ->',
            '     * current->stack @ donor +0x28, which reads NULL on the',
            '     * reordered device task_struct (crash sucompat_common+0x2bc,',
            '     * fault 0x3fc8, boot80 pstore). AT_EMPTY_PATH only needs a',
            '     * readable NUL in the caller\'s user memory: use the terminator',
            '     * of the original su path string. */',
            '    return (char __user *)orig + len;',
            '}'),
        'P63a empty_user_path without current->stack')

    ok1 = patch_file(
        root, 'feature/sucompat.c',
        '    regs->__PT_PARM2_REG = empty_user_path();',
        '    regs->__PT_PARM2_REG = empty_user_path(fn, strlen(path));',
        'P63b call site passes orig user terminator')

    ok2 = patch_file(
        root, 'feature/sucompat.c',
        '    return userspace_stack_buffer(ksud_path, sizeof(ksud_path));',
        blk('    /* y7s-adapt P63: same current->stack landmine as empty_user_path;',
            '     * zero callers on this port - neutered so any future revival',
            '     * fails visibly here instead of faulting in kernel space. */',
            '    (void)ksud_path;',
            '    return NULL;'),
        'P63c neuter dead ksud_user_path landmine')
    return ok0 and ok1 and ok2


def do_p64_seccomp_drop(root):
    """P64: boot81 proved the su redirect chain end-to-end - the manager's
    probe spawns a uid=0 :root:0 process - which then DIES to the app's
    INHERITED seccomp filter (SIGSYS on setgid, syscall 144, tombstone
    07:49..08:00 x7). KernelSU's stock disable_seccomp() uses donor
    task_struct members and the for_each_thread walk that already crashed
    as a P54/P55-class wild write; PD2157's driver does the same thing with
    a layout self-check instead.

    Device-true constants, extracted from the device vmlinux
    (kernel/vmlinux_y7s_A11.elf, IDA session, P63-D notes):
      - thread_info.flags lives at task_struct+0x0: syscall_trace_enter reads
        *(u64*)current for all TIF gating; TIF_SECCOMP = bit 11 (0x800,
        the exact guard before __secure_computing).
      - __secure_computing reads current->seccomp.mode at +0x890 (2192);
        __seccomp_filter reads current->seccomp.filter at +0x898 (2200).
    Current-task-only clear (the exec'd child is single-threaded; children
    fork from a clean state), guarded PD2157-style: only touch the fields
    when mode==SECCOMP_MODE_FILTER(2) and the filter pointer looks like a
    kernel address, else print and leave it alone."""
    J = chr(10)
    def blk(*lines):
        return J.join(lines)

    ok0 = patch_file(
        root, 'policy/app_profile.c',
        '    setup_mount_ns(profile->namespaces);',
        blk('    /* y7s-adapt P64: drop the inherited seccomp filter on THIS task',
            '     * only, with raw device-true offsets (task_struct is reordered on',
            '     * this fork - see P55/P63-D):',
            '     *   thread_info.flags @ +0x0, TIF_SECCOMP = bit 11 (0x800)',
            '     *   seccomp.mode   @ +0x890   (SECCOMP_MODE_FILTER == 2)',
            '     *   seccomp.filter @ +0x898',
            '     * All three were measured on the device vmlinux (IDA:',
            '     * syscall_trace_enter / __secure_computing / __seccomp_filter).',
            '     * No locks, no thread walk (the P55 crash class), and a PD2157-style',
            '     * layout self-check: mismatched mode/filter -> print and leave it. */',
            '    {',
            '        struct task_struct *y7s_t = current;',
            '        u64 y7s_flags = *(volatile u64 *)((char *)y7s_t + 0x0);',
            '        u32 y7s_mode = *(volatile u32 *)((char *)y7s_t + 0x890);',
            '        u64 y7s_flt = *(volatile u64 *)((char *)y7s_t + 0x898);',
            '        if (y7s_mode == 2 && (y7s_flt >> 48) == 0xffff) {',
            '            *(volatile u64 *)((char *)y7s_t + 0x0) =',
            '                y7s_flags & ~0x800ULL;',
            '            *(volatile u32 *)((char *)y7s_t + 0x890) = 0;',
            '            *(volatile u64 *)((char *)y7s_t + 0x898) = 0;',
            '            pr_info("y7s P64: seccomp dropped (flags=%llx flt=%llx)",',
            '                   y7s_flags, y7s_flt);',
            '        } else if (y7s_mode == 0) {',
            '            pr_info("y7s P64: seccomp already off");',
            '        } else {',
            '            pr_info("y7s P64: seccomp layout mismatch (mode=%u flt=%llx) - leaving it alone",',
            '                   y7s_mode, y7s_flt);',
            '        }',
            '    }',
            '',
            '    setup_mount_ns(profile->namespaces);'),
        'P64 current-only guarded seccomp drop')
    return ok0


def do_p65_crown_retry(root):
    """P65: the manager UI stays "不支持" because ksuVersion comes from the
    fd+ioctl channel, which needs the manager-appid crown. P38+P39 already
    recorded that filp_open in the module init context fails silently
    (IS_ERR, no trace), so track_throne(false) at late-load init very likely
    never crowns. Two changes:

    P65b - retry the crown from a normal workqueue context (5 tries, 10s
    apart) while the appid is invalid, printing the outcome each time.
    NOTE the first attempt anchored the insert on `#include <asm/cpufeature.h>`
    / `<linux/version.h>` - those live INSIDE the donor's x86-only
    `#if defined(__x86_64__) && !CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER`
    block (guarded by an #error), so on arm64 the declarations compiled out
    (implicit-decl errors, p65build log). Anchor on the top-level
    `#include "preinit/preinit.h"` instead.

    P65a - add "init" to the P62 permissive degrade list: our root daemon
    runs in the init domain and is EACCES-blocked from reading the module
    dbg_* params (dbg_mgr/dbg_t42/dbg_slide); with init permissive the
    daemon can read them and klog-window roulette stops mattering."""
    J = chr(10)
    T = chr(9)
    def blk(*lines):
        return J.join(lines)

    ok0 = patch_file(
        root, 'core/init.c',
        '#include "preinit/preinit.h"',
        blk('#include "preinit/preinit.h"',
            '',
            '#include "manager/manager_identity.h"',
            '',
            '/* y7s-adapt P65b: track_throne runs from the module init context',
            ' * where filp_open fails silently (P38+P39 record) - retry the',
            ' * manager-appid crown from a normal workqueue context. */',
            'static void y7s_p65_throne_retry(struct work_struct *w);',
            'static DECLARE_DELAYED_WORK(y7s_p65_throne_work, y7s_p65_throne_retry);',
            'static int y7s_p65_throne_tries;',
            'static void y7s_p65_throne_retry(struct work_struct *w)',
            '{',
            T + 'if (ksu_is_manager_appid_valid())',
            T + T + 'return;',
            T + 'if (++y7s_p65_throne_tries > 5) {',
            T + T + 'pr_err("y7s P65: crown still invalid after retries, giving up");',
            T + T + 'return;',
            T + '}',
            T + 'pr_info("y7s P65: crown retry #%d", y7s_p65_throne_tries);',
            T + 'track_throne(false);',
            T + 'if (ksu_is_manager_appid_valid()) {',
            T + T + 'pr_info("y7s P65: crown OK after retry #%d appid=%d",',
            T + T + T + 'y7s_p65_throne_tries, (int)ksu_get_manager_appid());',
            T + T + 'return;',
            T + '}',
            T + 'schedule_delayed_work(&y7s_p65_throne_work, msecs_to_jiffies(10000));',
            '}'),
        'P65b throne retry work (top-level anchor)')

    ok1 = patch_file(
        root, 'core/init.c',
        '        track_throne(false);',
        blk('        track_throne(false);',
            '        if (!ksu_is_manager_appid_valid())',
            '            schedule_delayed_work(&y7s_p65_throne_work, msecs_to_jiffies(5000));'),
        'P65b schedule first retry')

    ok2 = patch_file(
        root, 'selinux/selinux.c',
        T + T + '"shell", "untrusted_app", "untrusted_app_25",',
        blk(T + T + '"init", "shell", "untrusted_app", "untrusted_app_25",'),
        'P65a init domain permissive')
    return ok0 and ok1 and ok2


def do_p66_bridge_uid_device_true(root):
    """P66: found the UI blocker by code reading. ksu_hook_setresuid (the
    bridge) reads the caller's uid with the DONOR-compiled current_uid()
    - the exact task_struct layout disease P57 fixed in six other gates
    but missed here. On the reordered device task_struct that reads
    garbage, so is_uid_manager(new_uid) is always false and
    ksu_install_fd() NEVER runs for the manager - hence no [ksu_driver]
    fd, GET_INFO never answers, isManager=false, UI stuck on "不支持"
    while the su redirect chain itself works (boot84/85 :root:0 uid=0).

    Fix: use the P57 device-true helpers (manager/manager_identity.h:
    y7s_dev_uid/y7s_dev_euid read cred via task+0x640) in the bridge's
    setresuid hook and the root-execve sulog capture check."""
    J = chr(10)
    def blk(*lines):
        return J.join(lines)

    ok0 = patch_file(
        root, 'hook/syscall_event_bridge.c',
        '#include "preinit/preinit.h"',
        blk('#include "preinit/preinit.h"',
            '#include "manager/manager_identity.h"   /* y7s-adapt P66: device-true uid helpers */'),
        'P66a bridge include manager_identity')

    ok1 = patch_file(
        root, 'hook/syscall_event_bridge.c',
        blk('    uid_t old_uid = current_uid().val;',
            '    long ret = ksu_call_saved_syscall(orig_nr, regs);'),
        blk('    /* y7s-adapt P66: donor current_uid() reads the reordered',
            '     * task_struct wrong (P57 class) - fd install never fired. */',
            '    uid_t old_uid = y7s_dev_uid();',
            '    long ret = ksu_call_saved_syscall(orig_nr, regs);'),
        'P66b setresuid old_uid device-true')

    ok2 = patch_file(
        root, 'hook/syscall_event_bridge.c',
        '    ksu_handle_setresuid(old_uid, current_uid().val);',
        '    ksu_handle_setresuid(old_uid, y7s_dev_uid());',
        'P66b setresuid new_uid device-true')

    ok3 = patch_file(
        root, 'hook/syscall_event_bridge.c',
        '    if (current_euid().val == 0)',
        '    if (y7s_dev_euid() == 0)',
        'P66c root-execve capture euid device-true')
    return ok0 and ok1 and ok2 and ok3


def do_p67_fd_counters(root):
    """P67: the UI handshake (isManager -> version -> "working") still fails
    and every printk oracle is invisible through the daemon klog channel,
    while the dbg_* module params ARE readable from the daemon since P65a.
    Add two counters so ONE build separates the four failure classes:
      dbg_resuid - ksu_handle_setresuid invocations (hook fired at all?)
      dbg_fd     - successful ksu_install_fd_with_permissions (fd landed?)
    dbg_resuid>0 + dbg_fd=0 -> uid/crown mismatch; dbg_resuid=0 -> slot 147
    dead; dbg_fd>0 -> fd fine, problem is on the app side (scan/ioctl)."""
    J = chr(10)
    def blk(*lines):
        return J.join(lines)

    ok0 = patch_file(
        root, 'supercall/supercall.c',
        'static int ksu_install_fd_with_permissions(unsigned int fd_flags, unsigned long permissions)',
        blk('#include <linux/moduleparam.h>   /* y7s-adapt P67: needed for module_param_named */',
            '/* y7s-adapt P67: fd-install observability (dbg_* params are the',
            ' * only readable channel from the daemon; klog prints never show). */',
            'int ksu_dbg_fd;',
            'int ksu_dbg_resuid;',
            'module_param_named(dbg_fd, ksu_dbg_fd, int, 0444);',
            'module_param_named(dbg_resuid, ksu_dbg_resuid, int, 0444);',
            '',
            'static int ksu_install_fd_with_permissions(unsigned int fd_flags, unsigned long permissions)'),
        'P67a counters declared + exported')

    ok1 = patch_file(
        root, 'supercall/supercall.c',
        '    fd_install(fd, filp);',
        blk('    fd_install(fd, filp);',
            '    ksu_dbg_fd++;   /* y7s-adapt P67: count successful installs */'),
        'P67b dbg_fd increment')

    ok2 = patch_file(
        root, 'hook/setuid_hook.c',
        'int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)',
        blk('extern int ksu_dbg_resuid;   /* y7s-adapt P67: supercall.c */',
            '',
            'int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)'),
        'P67c extern for hook counter')

    ok3 = patch_file(
        root, 'hook/setuid_hook.c',
        '    pr_info("y7s P42: setresuid old=%d new=%d mgr=%d' + chr(92) + 'n",',
        blk('    ksu_dbg_resuid++;   /* y7s-adapt P67: hook fired */',
            '    pr_info("y7s P42: setresuid old=%d new=%d mgr=%d' + chr(92) + 'n",'),
        'P67d dbg_resuid increment')
    return ok0 and ok1 and ok2 and ok3


def do_p68_getinfo_counters(root):
    """P68: P67 proved dbg_fd counts installs (0->3 after a manager probe)
    but the UI still says "not supported". The remaining unknown is the
    LAST hop: does the manager's libkernelsu actually reach the driver?
    dbg_gi   - do_get_info invocations (app found the fd AND ioctl ran)
    dbg_gim  - responses with FLAG_MANAGER set (driver-side is_manager)
    dbg_gi=0 after a manager start -> the app never reaches the ioctl
    (fd scan miss / ioctl number mismatch); dbg_gi>0 + dbg_gim=0 ->
    driver-side is_manager() false; both >0 -> the app got the truth and
    the fault is above (uapi compare / version parse)."""
    J = chr(10)
    def blk(*lines):
        return J.join(lines)

    ok0 = patch_file(
        root, 'supercall/dispatch.c',
        'static int do_get_info(void __user *arg)',
        blk('#include <linux/moduleparam.h>   /* y7s-adapt P68: P67 lesson */',
            '/* y7s-adapt P68: GET_INFO observability (same reason as P67). */',
            'int ksu_dbg_gi;',
            'int ksu_dbg_gim;',
            'module_param_named(dbg_gi, ksu_dbg_gi, int, 0444);',
            'module_param_named(dbg_gim, ksu_dbg_gim, int, 0444);',
            '',
            'static int do_get_info(void __user *arg)'),
        'P68a counters declared + exported')

    ok1 = patch_file(
        root, 'supercall/dispatch.c',
        '    struct ksu_get_info_cmd cmd = { .version = KERNEL_SU_VERSION, .flags = 0 };',
        blk('    struct ksu_get_info_cmd cmd = { .version = KERNEL_SU_VERSION, .flags = 0 };',
            '    ksu_dbg_gi++;   /* y7s-adapt P68: GET_INFO served (modern path only) */'),
        'P68b dbg_gi increment')

    ok2 = patch_file(
        root, 'supercall/dispatch.c',
        '        cmd.flags |= KSU_GET_INFO_FLAG_MANAGER;',
        blk('        cmd.flags |= KSU_GET_INFO_FLAG_MANAGER;',
            '        ksu_dbg_gim++;   /* y7s-adapt P68: manager answered */'),
        'P68c dbg_gim increment', 2)

    return ok0 and ok1 and ok2


def do_p69_getinfo_fault_probe(root):
    """P69: P68 proved the app's GET_INFO reaches do_get_info (dbg_gi=12,
    manager flag set every time) yet the app retries -> the userspace copy
    must be failing (its g_version cache never populates). Count the
    copy_to_user failures and capture the last argp so the next readout
    separates EFAULT-on-valid-pointer (uaccess disease) from a mangled arg
    (dispatch disease): dbg_gierr (count), dbg_giarg (last argp value)."""
    J = chr(10)
    def blk(*lines):
        return J.join(lines)

    ok0 = patch_file(
        root, 'supercall/dispatch.c',
        'int ksu_dbg_gi;',
        blk('int ksu_dbg_gi;',
            'int ksu_dbg_gierr;',
            'unsigned long ksu_dbg_giarg;',
            'module_param_named(dbg_gierr, ksu_dbg_gierr, int, 0444);',
            'module_param_named(dbg_giarg, ksu_dbg_giarg, ulong, 0444);'),
        'P69a fault probe counters')

    ok1 = patch_file(
        root, 'supercall/dispatch.c',
        '    ksu_dbg_gi++;   /* y7s-adapt P68: GET_INFO served (modern path only) */',
        blk('    ksu_dbg_gi++;   /* y7s-adapt P68: GET_INFO served (modern path only) */',
            '    ksu_dbg_giarg = (unsigned long)arg;   /* y7s-adapt P69 */'),
        'P69b capture argp')

    ok2 = patch_file(
        root, 'supercall/dispatch.c',
        blk('    if (copy_to_user(arg, &cmd, sizeof(cmd))) {',
            '        pr_err("get_version: copy_to_user failed' + chr(92) + 'n");',
            '        return -EFAULT;',
            '    }'),
        blk('    if (copy_to_user(arg, &cmd, sizeof(cmd))) {',
            '        pr_err("get_version: copy_to_user failed' + chr(92) + 'n");',
            '        ksu_dbg_gierr++;   /* y7s-adapt P69 */',
            '        return -EFAULT;',
            '    }'),
        'P69c count EFAULT (both paths)', 2)
    return ok0 and ok1 and ok2

def do_p70_pan_safe_copy(root):
    """P70: P69 nailed the final disease. dbg_gierr=24/24 with a VALID
    userspace argp: every copy_to_user in the module faults. The module's
    headers are VANILLA linux-4.14.186 (no ARM64_PAN, no SW_TTBR0_PAN in
    that tree), so its inline copy_to_user calls the raw __arch_copy_to_user
    with NO PAN window; the device kernel has CONFIG_ARM64_PAN +
    CONFIG_ARM64_SW_TTBR0_PAN and MT6768 (A55/A75, ARMv8.2) runs hardware
    PAN, so kernel user-writes fault unless PSTATE.PAN is cleared - hence
    EFAULT on every reply (strncpy_from_user works because it resolves to
    the kernel's OWN out-of-line export which does the PAN dance).

    Fix: y7s_copy_to_user - access_ok + explicit HW-PAN window around
    __arch_copy_to_user - used for the GET_INFO replies for now; the same
    helper generalizes to the other copy_to_user sites later."""
    J = chr(10)
    NL = chr(92) + 'n'
    def blk(*lines):
        return J.join(lines)

    ok0 = patch_file(
        root, 'supercall/dispatch.c',
        'static int do_get_info(void __user *arg)',
        blk('/* y7s-adapt P70: PAN-safe user copy. The donor headers are vanilla',
            ' * 4.14.186 (no PAN support at all), so their inline copy_to_user',
            ' * calls the raw __arch_copy_to_user with no PSTATE.PAN window -',
            ' * on this device (CONFIG_ARM64_PAN + SW_TTBR0_PAN, HW PAN active',
            ' * on A55/A75) that faults on every reply (P69: dbg_gierr=24/24',
            ' * on a valid argp). Open the PAN window explicitly. */',
            'static unsigned long y7s_copy_to_user(void __user *to, const void *from, unsigned long n)',
            '{',
            '    unsigned long ret = n;',
            '    if (access_ok(VERIFY_WRITE, to, n)) {',
            '        asm volatile(".arch_extension pan' + NL + '"',
            '                     "msr pan, #0' + NL + '"',
            '                     ::: "memory");',
            '        ret = __arch_copy_to_user(__uaccess_mask_ptr(to), from, n);',
            '        asm volatile(".arch_extension pan' + NL + '"',
            '                     "msr pan, #1' + NL + '"',
            '                     ::: "memory");',
            '    }',
            '    return ret;',
            '}',
            '',
            'static int do_get_info(void __user *arg)'),
        'P70a y7s_copy_to_user helper')

    ok1 = patch_file(
        root, 'supercall/dispatch.c',
        '    cmd.uapi_version = KERNEL_SU_UAPI_VERSION;' + chr(10) + chr(10) + '    if (copy_to_user(arg, &cmd, sizeof(cmd))) {',
        '    cmd.uapi_version = KERNEL_SU_UAPI_VERSION;' + chr(10) + chr(10) + '    if (y7s_copy_to_user(arg, &cmd, sizeof(cmd))) {',
        'P70b GET_INFO modern reply uses PAN-safe copy')

    ok2 = patch_file(
        root, 'supercall/dispatch.c',
        '    cmd.features = KSU_FEATURE_MAX;' + chr(10) + chr(10) + '    if (copy_to_user(arg, &cmd, sizeof(cmd))) {',
        '    cmd.features = KSU_FEATURE_MAX;' + chr(10) + chr(10) + '    if (y7s_copy_to_user(arg, &cmd, sizeof(cmd))) {',
        'P70c GET_INFO legacy reply uses PAN-safe copy')
    return ok0 and ok1

def do_p71_raw_copy_probe(root):
    """P71: P70 (explicit HW-PAN window) did NOT move dbg_gierr (24/24 with
    a valid argp). Bypass every donor wrapper (kasan_check_read /
    check_object_size / access_ok) and call the device's own exported
    primitive directly, recording its RAW return value into dbg_giret:
      0  -> primitive fine, the donor wrapper layer was the killer
      16 -> the primitive itself refuses (TTBR0/PAN runtime detail)
    Only the modern GET_INFO copy changes; the EFAULT branch keeps
    counting into dbg_gierr for continuity."""
    J = chr(10)
    def blk(*lines):
        return J.join(lines)

    ok0 = patch_file(
        root, 'supercall/dispatch.c',
        'int ksu_dbg_gierr;',
        blk('int ksu_dbg_gierr;',
            'int ksu_dbg_giret;',
            'module_param_named(dbg_giret, ksu_dbg_giret, int, 0444);'),
        'P71a dbg_giret param')

    NL = chr(92) + 'n'
    ok1 = patch_file(
        root, 'supercall/dispatch.c',
        '    cmd.uapi_version = KERNEL_SU_UAPI_VERSION;' + chr(10) + chr(10) + '    if (y7s_copy_to_user(arg, &cmd, sizeof(cmd))) {',
        blk('    cmd.uapi_version = KERNEL_SU_UAPI_VERSION;',
            '',
            '    do {   /* y7s-adapt P72: PAN window + raw primitive (P70 had',
            '         * the window but the donor access_ok rejected the pointer',
            '         * first; P71 had the raw call but no window - giret=16). */',
            '        unsigned long y7s_unc;',
            '        asm volatile(".arch_extension pan' + NL + '"',
            '                     "msr pan, #0' + NL + '"',
            '                     ::: "memory");',
            '        y7s_unc = __arch_copy_to_user(',
            '            __uaccess_mask_ptr(arg), &cmd, sizeof(cmd));',
            '        asm volatile(".arch_extension pan' + NL + '"',
            '                     "msr pan, #1' + NL + '"',
            '                     ::: "memory");',
            '        ksu_dbg_giret = (int)y7s_unc;',
            '        if (y7s_unc) {',
            '            ksu_dbg_gierr++;',
            '            return -EFAULT;',
            '        }',
            '    } while (0);',
            '    return 0;',
            '    if (y7s_copy_to_user(arg, &cmd, sizeof(cmd))) {'),
        'P72 modern GET_INFO PAN window + raw primitive')
    return ok0 and ok1

def do_p73_koreloc_copy(root):
    """P73: P72 (PAN window + raw __arch_copy_to_user) still returns 16 for
    all 16 bytes. The last unproven hop is the MODULE LOADER's resolution
    of the UND symbol __arch_copy_to_user (the junk-rename collateral is
    a known suspect). Route the call through koreloc instead: register the
    device-true static address (IDA: 0xffffff8009117000) and call the
    runtime-resolved pointer in the P72 copy block. dbg_giret=0 now ->
    the loader resolution was the killer; still 16 -> the primitive's
    TTBR0 dance fails in our context and the next probe reads
    current+0x48 directly."""
    J = chr(10)
    def blk(*lines):
        return J.join(lines)

    ok0 = patch_file(
        root, 'infra/symbol_resolver.c',
        '    { "selinux_state", 0xffffff80097eebf8UL },      /* y7s-adapt P62: 设备 sel_write_load 的 avc_has_perm 首参实证；ss@+0x18 */',
        '    { "selinux_state", 0xffffff80097eebf8UL },      /* y7s-adapt P62: 设备 sel_write_load 的 avc_has_perm 首参实证；ss@+0x18 */' + J
        + '    { "__arch_copy_to_user", 0xffffff8009117000UL },      /* y7s-adapt P73: IDA 实测，绕装载器解析直调 */',
        'P73a koreloc __arch_copy_to_user')

    ok1 = patch_file(
        root, 'supercall/dispatch.c',
        '        y7s_unc = __arch_copy_to_user(',
        blk('        {   /* y7s-adapt P73: call the koreloc-resolved primitive */',
            '            extern unsigned long ksu_koreloc_resolve(const char *name);',
            '            typedef unsigned long (*y7s_ctu_fn)(void __user *, const void *, unsigned long);',
            '            y7s_ctu_fn y7s_ctu = (y7s_ctu_fn)ksu_koreloc_resolve("__arch_copy_to_user");',
            '            y7s_unc = y7s_ctu ? y7s_ctu(arg, &cmd, sizeof(cmd)) : 0xBEEFULL;',
            '        }',
            '        if (y7s_unc == 0xBEEF)',
            '            y7s_unc = __arch_copy_to_user('),
        'P73b koreloc call in the P72 block')

    return ok0 and ok1

def do_p74_koreloc_uaccess_global(root):
    """P74: the manager's superuser grant fails with "更新 App Profile 失败"
    - do_set_app_profile still copies with the loader-resolved
    copy_from_user, i.e. the P73 disease on every OTHER user-copy site.
    Register __arch_copy_from_user in koreloc (IDA: 0xffffff80091169c0;
    __arch_copy_to_user was already registered by P73), add an
    include/y7s_uaccess.h that remaps copy_to_user/copy_from_user to
    koreloc-direct helpers, and include it from dispatch.c so ALL ioctl
    handlers (SET_APP_PROFILE, GET/SET_ALLOW_LIST, GET_APP_PROFILE, ...)
    are healed in one shot."""
    J = chr(10)
    def blk(*lines):
        return J.join(lines)

    header_text = blk(
        '/* y7s-adapt P74: koreloc-direct user copies.',
        ' *',
        ' * The module loader resolves UND symbols unreliably on this',
         ' * device (junk-rename collateral): the loader-resolved',
        ' * __arch_copy_to_user/__arch_copy_from_user point at garbage,',
        ' * so every copy_to_user/copy_from_user in the module faults',
        ' * (P69: 24/24 EFAULT on a valid pointer; P73: the koreloc',
        ' * direct call heals it, dbg_giret=0). This header remaps both',
        ' * primitives to koreloc-resolved calls so every call site is',
        ' * covered at once.',
        ' *',
        ' * Keep the helper names distinct (y7s_k_*) - dispatch.c already',
        ' * has a local y7s_copy_to_user from P70. */',
        '#ifndef _Y7S_UACCESS_H_',
        '#define _Y7S_UACCESS_H_',
        '',
        '#include <linux/uaccess.h>',
        '',
        'extern unsigned long ksu_koreloc_resolve(const char *name);',
        '',
        'static inline unsigned long y7s_k_copy_to_user(void __user *to, const void *from, unsigned long n)',
        '{',
        '    unsigned long (*fn)(void __user *, const void *, unsigned long);',
        '    if (!n)',
        '        return 0;',
        '    fn = (void *)ksu_koreloc_resolve("__arch_copy_to_user");',
        '    return fn ? fn(to, from, n) : n;',
        '}',
        '',
        'static inline unsigned long y7s_k_copy_from_user(void *to, const void __user *from, unsigned long n)',
        '{',
        '    unsigned long (*fn)(void *, const void __user *, unsigned long);',
        '    if (!n)',
        '        return 0;',
        '    fn = (void *)ksu_koreloc_resolve("__arch_copy_from_user");',
        '    return fn ? fn(to, from, n) : n;',
        '}',
        '',
        '#undef copy_to_user',
        '#undef copy_from_user',
        '#define copy_to_user y7s_k_copy_to_user',
        '#define copy_from_user y7s_k_copy_from_user',
        '',
        '#endif /* _Y7S_UACCESS_H_ */',
        '')

    ok0b = patch_file(
        root, 'supercall/dispatch.c',
        '#include "preinit/preinit.h"',
        '#include "preinit/preinit.h"' + J + '#include "y7s_uaccess.h"   /* y7s-adapt P74: koreloc copies */',
        'P74c dispatch.c includes koreloc uaccess')

    ok1 = patch_file(
        root, 'infra/symbol_resolver.c',
        '    { "__arch_copy_to_user", 0xffffff8009117000UL },      /* y7s-adapt P73: IDA 实测，绕装载器解析直调 */',
        '    { "__arch_copy_to_user", 0xffffff8009117000UL },      /* y7s-adapt P73: IDA 实测，绕装载器解析直调 */' + J
        + '    { "__arch_copy_from_user", 0xffffff80091169c0UL },    /* y7s-adapt P74: IDA 实测 */',
        'P74a koreloc __arch_copy_from_user')

    ok2 = write_new_file(root, 'include/y7s_uaccess.h', header_text,
                         'P74b y7s_uaccess.h header')
    return ok0b and ok1 and ok2

def do_p75_neuter_tp_marker(root):
    """P75: user smoke test panicked on revoke-grant (pstore: do_set_app_profile
    -> ksu_mark_running_process -> ksu_mark_running_process_locked, fault at
    0x400000002d8). The whole tp_marker family is donor-layout code:
    for_each_process_thread walks tasks/thread_head with DONOR list-head
    offsets (garbage pointers - the observed panic), and the flag ops
    set/clear_tsk_thread_flag use DONOR thread_info offsets (wild writes,
    P50 class). All of it only feeds the sys_enter tracepoint/kprobe
    dispatch backend, which this port does not use (direct syscall-table
    backend). Neuter the entire family; the direct-table backend loses
    nothing."""
    J = chr(10)
    def blk(*lines):
        return J.join(lines)

    ok0 = patch_file(
        root, 'hook/tp_marker.h',
        blk('static inline void ksu_set_task_tracepoint_flag(struct task_struct *t)',
            '{',
            '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)',
            '    set_task_syscall_work(t, SYSCALL_TRACEPOINT);',
            '#else',
            '    set_tsk_thread_flag(t, TIF_SYSCALL_TRACEPOINT);',
            '#endif',
            '}'),
        blk('/* y7s-adapt P75: set_tsk_thread_flag uses DONOR thread_info',
            ' * offsets - a wild write on this reordered task_struct (P50',
            ' * class); the tracepoint dispatch backend is unused here',
            ' * (direct syscall-table backend). No-op. */',
            'static inline void ksu_set_task_tracepoint_flag(struct task_struct *t)',
            '{',
            '    (void)t;',
            '}'),
        'P75a neuter set flag inline')

    ok1 = patch_file(
        root, 'hook/tp_marker.h',
        blk('static inline void ksu_clear_task_tracepoint_flag(struct task_struct *t)',
            '{',
            '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)',
            '    clear_task_syscall_work(t, SYSCALL_TRACEPOINT);',
            '#else',
            '    clear_tsk_thread_flag(t, TIF_SYSCALL_TRACEPOINT);',
            '#endif',
            '}'),
        blk('static inline void ksu_clear_task_tracepoint_flag(struct task_struct *t)',
            '{',
            '    (void)t;   /* y7s-adapt P75: donor thread_info offsets - no-op */',
            '}'),
        'P75b neuter clear flag inline')

    ok2 = patch_file(
        root, 'hook/tp_marker.c',
        'void ksu_mark_running_process_locked(void)' + J + '{',
        'void ksu_mark_running_process_locked(void)' + J + '{' + J
        + '    return;   /* y7s-adapt P75: donor-layout walker panicked on revoke */',
        'P75c neuter mark_running walker')

    ok3 = patch_file(
        root, 'hook/tp_marker.c',
        'static void handle_process_mark(bool mark)' + J + '{',
        'static void handle_process_mark(bool mark)' + J + '{' + J
        + '    (void)mark;' + J
        + '    return;   /* y7s-adapt P75: donor-layout walker - unused backend */',
        'P75d neuter mark_all walker')

    ok4 = patch_file(
        root, 'hook/tp_marker.c',
        'int ksu_get_task_mark(pid_t pid)' + J + '{',
        'int ksu_get_task_mark(pid_t pid)' + J + '{' + J
        + '    (void)pid;' + J
        + '    return 0;   /* y7s-adapt P75: not marked (backend unused) */',
        'P75e neuter get_task_mark')

    ok5 = patch_file(
        root, 'hook/tp_marker.c',
        'int ksu_set_task_mark(pid_t pid, bool mark)' + J + '{',
        'int ksu_set_task_mark(pid_t pid, bool mark)' + J + '{' + J
        + '    (void)pid; (void)mark;' + J
        + '    return 0;   /* y7s-adapt P75: thread-flag write is a wild write here */',
        'P75f neuter set_task_mark')

    ok6 = patch_file(
        root, 'hook/tp_marker.c',
        'void ksu_clear_task_tracepoint_flag_if_needed(struct task_struct *t)' + J + '{',
        'void ksu_clear_task_tracepoint_flag_if_needed(struct task_struct *t)' + J + '{' + J
        + '    (void)t;' + J
        + '    return;   /* y7s-adapt P75: donor thread_info offsets - no-op */',
        'P75g neuter clear_if_needed')
    return ok0 and ok1 and ok2 and ok3 and ok4 and ok5 and ok6



def do_p82_kernel_soft_reboot(root):
    """P82: perform the soft reboot IN-KERNEL. The manager's soft-reboot
    button runs `/data/adb/ksud soft-reboot` through a libsu root shell, but
    (a) the libsu shell flow dies on this device (the root session is killed
    on the button press, the command never execs), and (b) call_usermodehelper
    is vendor-locked (P81 probe: even /system/bin/sh via UMH returns -EPERM).
    The one path that demonstrably fires on every exec is our own syscall
    hook - so catch the exec of /data/adb/ksud with argv[1] == "soft-reboot"
    in ksu_handle_execve_sucompat_common and do the reboot right there:
    SIGKILL every pid > 2 except ourselves (kthreads ignore SIGKILL), then
    return 0. init respawns zygote/surfaceflinger and the boot animation
    replays. argv_user[1] is USER memory - the pointer itself is read with
    the koreloc-healed copy_from_user (the P74 header). dbg_srb counts
    catches, dbg_srbmiss counts path-hit/argv-miss (callable from any uid:
    the P82 catch runs BEFORE the P58 allow gate on purpose - the trigger
    just needs to exec the path)."""
    J = chr(10)
    def blk(*lines):
        return J.join(lines)

    ok0 = patch_file(
        root, 'infra/symbol_resolver.c',
        '    { "__arch_copy_from_user", 0xffffff80091169c0UL },    /* y7s-adapt P74: IDA 实测 */',
        '    { "__arch_copy_from_user", 0xffffff80091169c0UL },    /* y7s-adapt P74: IDA 实测 */' + J
        + '    { "send_sig", 0xffffff80080c7650UL },               /* y7s-adapt P82: 软重启用，设备 symtab */' + J
        + '    { "find_task_by_vpid", 0xffffff80080ded68UL },      /* y7s-adapt P82: 同上（SYM19 同址） */',
        'P82a koreloc send_sig + find_task_by_vpid')

    ok1 = patch_file(
        root, 'feature/sucompat.c',
        '#include "feature/sucompat.h"',
        '#include "feature/sucompat.h"' + J
        + '#include "y7s_uaccess.h"   /* y7s-adapt P82: koreloc copy_from_user */',
        'P82b1 sucompat includes koreloc uaccess')

    ok2 = patch_file(
        root, 'feature/sucompat.c',
        'static long ksu_handle_execve_sucompat_common(const char __user **filename_user,',
        blk('/* y7s-adapt P82: soft-reboot catch counters (file scope for the params) */',
            'static int ksu_dbg_srb;',
            'static int ksu_dbg_srbmiss;',
            'module_param_named(dbg_srb, ksu_dbg_srb, int, 0644);',
            'module_param_named(dbg_srbmiss, ksu_dbg_srbmiss, int, 0644);',
            '',
            'static long ksu_handle_execve_sucompat_common(const char __user **filename_user,'),
        'P82b2 file-scope dbg_srb/dbg_srbmiss params')

    ok3 = patch_file(
        root, 'feature/sucompat.c',
        '    /* y7s-adapt P58: the vendor anti-root execve hook denies',
        blk('    /* y7s-adapt P82: in-kernel soft reboot. The ksud shim route is',
            '     * dead on this device (libsu shell dies, UMH locked), but this',
            '     * hook fires on EVERY execve - catch the soft-reboot argv here',
            '     * and SIGKILL the userspace ourselves. Kthreads ignore',
            '     * SIGKILL; init (1) and kthreadd (2) are skipped. The catch',
            '     * runs BEFORE the P58 allow gate: any uid may trigger it. */',
            '    {',
            '        extern unsigned long ksu_koreloc_resolve(const char *name);',
            '        struct task_struct *(*y7s_find)(pid_t);',
            '        int (*y7s_kill)(int, struct task_struct *, int);',
            '        const char __user *y7s_a1p = NULL;',
            '        char y7s_arg1[32];',
            '        if (argv_user && path[0] == ' + chr(39) + '/' + chr(39),
            '            && !strncmp(path, "/data/adb/ksud", sizeof("/data/adb/ksud") - 1)) {',
            '            /* argv_user[1] is USER memory: read the pointer with',
            '             * the koreloc-healed copy_from_user, then the string. */',
            '            if (copy_from_user(&y7s_a1p, argv_user + 1, sizeof(y7s_a1p))',
            '                || !y7s_a1p',
            '                || strncpy_from_user(y7s_arg1, y7s_a1p, sizeof(y7s_arg1))',
            '                || strncmp(y7s_arg1, "soft-reboot", sizeof("soft-reboot") - 1)) {',
            '                ksu_dbg_srbmiss++;   /* path hit, argv miss */',
            '            } else {',
            '                y7s_find = (void *)ksu_koreloc_resolve("find_task_by_vpid");',
            '                y7s_kill = (void *)ksu_koreloc_resolve("send_sig");',
            '                if (y7s_find && y7s_kill) {',
            '                    int y7s_pid;',
            '                    for (y7s_pid = 3; y7s_pid < 65536; y7s_pid++) {',
            '                        struct task_struct *y7s_t = y7s_find(y7s_pid);',
            '                        if (y7s_t && y7s_t != current)',
            '                            y7s_kill(9, y7s_t, 1);',
            '                    }',
            '                    ksu_dbg_srb++;',
            '                }',
            '                return 0;   /* pretend the exec succeeded */',
            '            }',
            '        }',
            '    }',
            '',
            '    /* y7s-adapt P58: the vendor anti-root execve hook denies'),
        'P82b3 in-kernel soft reboot catch')
    return ok0 and ok1 and ok2 and ok3


def do_p83_reboot_install_slot(root):
    """P83: syscall-table slot for the reboot-install supercall.

    The real ksud (libksud.so / /data/adb/ksud) obtains its driver fd via
    `syscall(SYS_reboot, 0xDEADBEEF, 0xCAFEBABE, 0, &fd)` — upstream hooks
    this with a kprobe on sys_reboot (supercall.c), which is DEAD here
    (CONFIG_KPROBES off, register_kprobe = -ENOSYS stub, degradation noted
    since P1). Without this fd the manager's root shell
    (libsu -> libksud.so debug su -> GRANT_ROOT ioctl) falls back to a
    non-root sh and every shell feature (module install, soft reboot,
    superuser app-profile updates) silently fails.

    Slot 142 (__NR_reboot) joins the P41 five-slot direct table backend:
    magic pair -> ksu_install_fd() + koreloc copy_to_user(arg4) (same
    syscall-entry context class as the proven P73 ioctl path, so the
    koreloc __arch_copy_to_user is safe here); anything else forwards to
    the koreloc-resolved sys_reboot — NEVER call the saved table word:
    slots 147/221/281 hold vendor thunks (P43) whose calling convention
    is not fn8(regs->regs[0..7]), so a thunk at 142 would crash on every
    real reboot. koreloc sys_reboot = donor System.map 0xffffff80080daeac
    + runtime slide (same assumption as send_sig/find_task_by_vpid, P82).
    dbg_rb counts magic catches, dbg_rbfwd counts forwards."""
    J = chr(10)
    def blk(*lines):
        return J.join(lines)

    ok0 = patch_file(
        root, 'infra/symbol_resolver.c',
        '    { "find_task_by_vpid", 0xffffff80080ded68UL },      /* y7s-adapt P82: 同上（SYM19 同址） */',
        '    { "find_task_by_vpid", 0xffffff80080ded68UL },      /* y7s-adapt P82: 同上（SYM19 同址） */' + J
        + '    { "sys_reboot", 0xffffff80080daeacUL },             /* y7s-adapt P83: donor System.map，slot142 转发 */',
        'P83a koreloc sys_reboot')

    ok1 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        '#include "arch.h"' + J + '#include "klog.h" // IWYU pragma: keep',
        '#include "arch.h"' + J
        + '#include <linux/moduleparam.h>   /* y7s-adapt P83: dbg_rb/dbg_rbfwd params */' + J
        + '#include "y7s_uaccess.h"   /* y7s-adapt P83: koreloc copy_to_user */' + J
        + '#include "supercall/supercall.h"   /* y7s-adapt P83: ksu_install_fd */' + J
        + '#include "util.h"   /* y7s-adapt P83: ksu_close_fd */' + J
        + '#include "klog.h" // IWYU pragma: keep',
        'P83b syscall_hook includes')

    ok2 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        '__attribute__((used)) static long __nocfi ksu_hook_entry_c(int idx, int nr, struct pt_regs *regs)',
        blk('/* y7s-adapt P83: reboot-install supercall (manager/ksud driver-fd entry).',
            ' * Magic pair 0xDEADBEEF/0xCAFEBABE -> install the [ksu_driver] anon fd',
            ' * and write the number back to arg4; anything else forwards to the',
            ' * koreloc-resolved sys_reboot (the table slot may hold a vendor thunk,',
            ' * never call the saved word through fn8 — see P43). */',
            'static int ksu_dbg_rb;',
            'static int ksu_dbg_rbfwd;',
            'module_param_named(dbg_rb, ksu_dbg_rb, int, 0644);',
            'module_param_named(dbg_rbfwd, ksu_dbg_rbfwd, int, 0644);',
            '',
            'static long ksu_hook_reboot(int orig_nr, const struct pt_regs *regs)',
            '{',
            '    unsigned long y7s_m1 = (unsigned long)PT_REGS_SYSCALL_PARM1(regs);',
            '    unsigned long y7s_m2 = (unsigned long)PT_REGS_PARM2(regs);',
            '    long (*y7s_reboot)(unsigned long, unsigned long, unsigned long, unsigned long);',
            '    if (y7s_m1 == 0xDEADBEEFUL && y7s_m2 == 0xCAFEBABEUL) {',
            '        int __user *y7s_outp = (int __user *)PT_REGS_SYSCALL_PARM4(regs);',
            '        int y7s_fd = ksu_install_fd();',
            '        if (y7s_fd < 0) {',
            '            pr_err("y7s P83: ksu_install_fd failed: %d\\n", y7s_fd);',
            '            return -EINVAL;',
            '        }',
            '        if (copy_to_user(y7s_outp, &y7s_fd, sizeof(y7s_fd))) {',
            '            pr_err("y7s P83: fd copy_to_user failed\\n");',
            '            ksu_close_fd(y7s_fd);',
            '            return -EFAULT;',
            '        }',
            '        ksu_dbg_rb++;',
            '        return 0;',
            '    }',
            '    y7s_reboot = (void *)ksu_koreloc_resolve("sys_reboot");',
            '    if (y7s_reboot) {',
            '        ksu_dbg_rbfwd++;',
            '        return y7s_reboot(regs->regs[0], regs->regs[1], regs->regs[2], regs->regs[3]);',
            '    }',
            '    return ksu_call_saved_syscall(orig_nr, regs);',
            '}',
            '',
            '__attribute__((used)) static long __nocfi ksu_hook_entry_c(int idx, int nr, struct pt_regs *regs)'),
        'P83c ksu_hook_reboot')

    ok3 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        '    case 4: return ksu_hook_faccessat(nr, regs);',
        '    case 4: return ksu_hook_faccessat(nr, regs);' + J
        + '    case 5: return ksu_hook_reboot(nr, regs);',
        'P83d entry_c case 5')

    ok4 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        '__attribute__((naked)) static void ksu_stub_faccessat(void)' + J
        + '{' + J
        + '    asm volatile("mov x2, sp' + chr(92) + 'n' + chr(92) + 'tmov x1, #48' + chr(92) + 'n' + chr(92) + 'tmov x0, #4' + chr(92) + 'n' + chr(92) + 'tb ksu_hook_entry_c");' + J
        + '}',
        '__attribute__((naked)) static void ksu_stub_faccessat(void)' + J
        + '{' + J
        + '    asm volatile("mov x2, sp' + chr(92) + 'n' + chr(92) + 'tmov x1, #48' + chr(92) + 'n' + chr(92) + 'tmov x0, #4' + chr(92) + 'n' + chr(92) + 'tb ksu_hook_entry_c");' + J
        + '}' + J
        + '' + J
        + '/* y7s-adapt P83: slot 142 (reboot) stub. */' + J
        + '__attribute__((naked)) static void ksu_stub_reboot(void)' + J
        + '{' + J
        + '    asm volatile("mov x2, sp' + chr(92) + 'n' + chr(92) + 'tmov x1, #142' + chr(92) + 'n' + chr(92) + 'tmov x0, #5' + chr(92) + 'n' + chr(92) + 'tb ksu_hook_entry_c");' + J
        + '}',
        'P83e ksu_stub_reboot')

    ok5 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        '        static const int stub_nrs[5] = { __NR_setresuid, __NR_execve, __NR_execveat,' + J
        + '                                      __NR_newfstatat, __NR_faccessat };' + J
        + '        static void (*const stub_fns[5])(void) = {' + J
        + '            ksu_stub_setresuid, ksu_stub_execve, ksu_stub_execveat,' + J
        + '            ksu_stub_newfstatat, ksu_stub_faccessat };' + J
        + '        int i;' + J
        + '        for (i = 0; i < 5; i++)' + J
        + '            ksu_orig_saved[stub_nrs[i]] = ksu_syscall_table[stub_nrs[i]];',
        '        static const int stub_nrs[6] = { __NR_setresuid, __NR_execve, __NR_execveat,' + J
        + '                                      __NR_newfstatat, __NR_faccessat, __NR_reboot };' + J
        + '        static void (*const stub_fns[6])(void) = {' + J
        + '            ksu_stub_setresuid, ksu_stub_execve, ksu_stub_execveat,' + J
        + '            ksu_stub_newfstatat, ksu_stub_faccessat, ksu_stub_reboot };' + J
        + '        int i;' + J
        + '        for (i = 0; i < 6; i++)' + J
        + '            ksu_orig_saved[stub_nrs[i]] = ksu_syscall_table[stub_nrs[i]];',
        'P83f six-slot arrays + save loop')

    ok6 = patch_file(
        root, 'hook/arm64/syscall_hook.c',
        '        for (i = 0; i < 5; i++) {' + J
        + '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',
        '        for (i = 0; i < 6; i++) {' + J
        + '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',
        'P83g six-slot install loop')
    return ok0 and ok1 and ok2 and ok3 and ok4 and ok5 and ok6


def do_p86_neuter_set_init_pgrp(root):
    """P86: neuter do_set_init_pgrp - the soft-reboot killer.

    Evidence (dumps/pstore-free/261201-0455-softreboot-crash.bin): the first
    live soft-reboot attempt via the manager UI (execKsud("soft-reboot") ->
    fresh su->ksud root shell -> libksud.so soft-reboot -> ksud daemonize ->
    KSU_IOCTL_SET_INIT_PGRP) Oopsed at do_set_init_pgrp+0x40 [kernelsu]
    (96000005) and watchdog-reset the box. The handler walks
    current->group_leader + task_session()/task_pgrp() with DONOR task_struct
    offsets - the reordered device layout reads garbage (the P54/P63 layout
    disease class). ksud treats a failed set_init_pgrp as non-fatal (warn +
    continue), so return -ENOSYS up front. The original body stays below the
    early return as unreachable code - no #if 0 gymnastics (the first P86
    attempt with #if 0 broke the preprocessor nesting)."""
    J = chr(10)
    ok = patch_file(
        root, 'supercall/dispatch.c',
        'static int do_set_init_pgrp(void __user *arg)' + J + '{' + J + '    int err;',
        'static int do_set_init_pgrp(void __user *arg)' + J + '{' + J
        + '    /* y7s-adapt P86: vendor task_struct reorder -> group_leader/' + J
        + '     * session walk reads garbage; the first live soft reboot Oopsed' + J
        + '     * here and watchdog-reset the box (pstore 261201-0455). ksud' + J
        + '     * degrades gracefully on error - fail safe instead of crashing. */' + J
        + '    return -ENOSYS;' + J
        + '#if 0' + J
        + '    int err;',
        'P86 neuter do_set_init_pgrp (early return + #if 0)')
    ok2 = patch_file(
        root, 'supercall/dispatch.c',
        'out:' + J + '    write_unlock_irq(&tasklist_lock);' + J
        + '#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)' + J
        + '    free_pids(pids);' + J
        + '#endif' + J + J
        + '    return err;' + J + '}',
        'out:' + J + '    write_unlock_irq(&tasklist_lock);' + J
        + '#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)' + J
        + '    free_pids(pids);' + J
        + '#endif' + J + J
        + '    return err;' + J
        + '#endif /* y7s-adapt P86 */' + J + '}',
        'P86 close #if 0 at function tail', count=1)
    return ok and ok2


def do_p87_softreboot_libksud(root):
    """P87: route the manager's soft-reboot button to the kernel-side full
    respawn (the P82 SIGKILL storm) instead of ksud's fragile emulated
    stop/start.

    Field evidence (AGENTLOG P86 + the user's morning black screen): the
    emulated stop/start killed surfaceflinger + audio HAL into a SIGABRT
    respawn loop on this vendor box (screen stays black, boot_completed=0)
    and even on the "successful" attempt /sdcard FUSE died ("Transport
    endpoint is not connected"). The P82 kernel catch (SIGKILL every pid > 2,
    init respawns everything fresh) was proven CLEAN in the P76-era session
    (uptime 17111->17712 continuous, manager back online, kernel modules
    all alive).

    The manager button calls `libksud.so soft-reboot` (nativeLibraryDir path,
    NOT /data/adb/ksud), which the P82 path check missed. Extend the catch to
    match any path whose basename is libksud.so, keeping the argv[1] ==
    "soft-reboot" requirement: all other libksud.so invocations (install,
    module list, debug su...) pass through untouched - and their execve
    visits are counted by dbg_srbmiss, which doubles as an execve-hook
    liveness probe for non-app uids."""
    J = chr(10)
    ok = patch_file(
        root, 'feature/sucompat.c',
        '        if (argv_user && path[0] == ' + chr(39) + '/' + chr(39) + J
        + '            && !strncmp(path, "/data/adb/ksud", sizeof("/data/adb/ksud") - 1)) {',
        '            size_t y7s_plen = strnlen(path, sizeof(path));' + J
        + '            int y7s_path_hit;' + J
        + '            y7s_path_hit = (y7s_plen >= sizeof("/data/adb/ksud") - 1' + J
        + '                            && !strncmp(path, "/data/adb/ksud",' + J
        + '                                       sizeof("/data/adb/ksud") - 1))' + J
        + '                        || (y7s_plen >= sizeof("/libksud.so") - 1' + J
        + '                            && !strncmp(path + y7s_plen - (sizeof("/libksud.so") - 1),' + J
        + '                                        "/libksud.so",' + J
        + '                                        sizeof("/libksud.so") - 1));' + J
        + '            if (argv_user && path[0] == ' + chr(39) + '/' + chr(39) + ' && y7s_path_hit) {',
        'P87 libksud.so basename catch')
    return ok


def main():
    if len(sys.argv) != 2:
        raise SystemExit('用法: python ksu_414_patch.py <拷贝树>')
    root = sys.argv[1]
    if not os.path.exists(os.path.join(root, 'Kbuild')):
        raise SystemExit('%s 不是 KernelSU kernel 拷贝树（无 Kbuild）' % root)

    print('ksu_414_patch: %s' % root)
    steps = [
        do_p1_ksu_build_objm,
        do_p2_module_import_ns,
        do_p3_patch_memory,
        do_p4_selinux,
        do_p5_symbol_resolver,
        do_p6_tracepoint_guard,
        do_p8_minmax_pgtable,
        do_p10_syscall_fn_t,
        do_p11_nocfi_compat,
        do_p12_lsm_list_layout,
        do_p13_anon_seccomp,
        do_p14_fops_version_guards,
        do_p15_file_wrapper_member_guards,
        do_p16_su_mount_ns_degrade,
        do_p17_pkg_observer_fsnotify,
        do_p18_policy_guards,
        do_p19_selinux_inode_and_nofault,
        do_p20_sepolicy_triad_degrade,
        do_p21_supercall_twa,
        do_p22_lsm_guard,
        do_p23_close_fd,
        do_p24_umount,
        do_p25_seccomp,
        do_p26_rcu_read_lock_shim,
        do_p30_pgd_offset_fix,
        do_p31_pmd_sect_walk,
        do_p33_embedded_sha256,
        do_p35_escape_guard,
        do_p36_ghostlock_collateral_repair,
        do_p38_init_state_dump,
        do_p40_throne_incfs,
        do_p41_direct_table_backend,
        do_p42_setresuid_debug,
        do_p43_slot_readback,
        do_p44_fixmap_phys,
        do_p45_canary,
        do_p46_full_install,
        do_p47_cabi,
        do_p48_passthrough_probe,
        do_p49_two_slot,
        do_p50_sp_frame,
        do_p51_used_attr,
        do_p52_real_hooks,
        do_p53_sucompat_saved,
        do_p54_no_sighand,
        do_p55_preflight,
        do_p57_dev_uid_gates,
        do_p58_su_basename,
        do_p59_exec_redirect_saved,
        do_p60_strip_escape_mines,
        do_p61_runtime_bisect,
        do_p62_restore_domain,
        do_p63_stack_landmine,
        do_p64_seccomp_drop,
        do_p65_crown_retry,
        do_p66_bridge_uid_device_true,
        do_p67_fd_counters,
        do_p68_getinfo_counters,
        do_p69_getinfo_fault_probe,
        do_p70_pan_safe_copy,
        do_p71_raw_copy_probe,
        do_p73_koreloc_copy,
        do_p74_koreloc_uaccess_global,
        do_p75_neuter_tp_marker,
        do_p82_kernel_soft_reboot,
        do_p83_reboot_install_slot,
        do_p86_neuter_set_init_pgrp,
        # do_p87_softreboot_libksud DISABLED (P89): the SIGKILL-storm catch
        # crashed init (workqueue_prepare_cpu Oops -> watchdog reset) and is
        # superseded by the ksud-side watchdog (soft_reboot.rs P89: bounded
        # 90s boot wait + clean reboot(2) fallback via the slot-142 forward).
    ]
    ok = True
    for step in steps:
        if not step(root):
            ok = False
    if FAILURES:
        print('\nFAILED 补丁:')
        for f in FAILURES:
            print('  - %s' % f)
        raise SystemExit(1)
    print('全部补丁应用成功。')
    return 0


if __name__ == '__main__':
    sys.exit(main())
