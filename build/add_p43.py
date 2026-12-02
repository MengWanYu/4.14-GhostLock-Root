# Add do_p43_slot_readback to tools/ksu_414_patch.py
p = 'tools/ksu_414_patch.py'
s = open(p, encoding='utf-8').read()
J = chr(10)

src_lines = [
    'def do_p43_slot_readback(root):',
    '    """P43: the "patch syscall" print happens BEFORE ksu_patch_text, so a',
    '    silent write failure is invisible. Print the READBACK of the slot after',
    '    each patch - this is the only ground truth for whether the table write',
    '    landed. (Also: NEVER gadget-leak inside the syscall table region - the',
    '    +8 side-write corrupts the adjacent slot and panics the next caller.)"""',
    '    J = chr(10)',
    "    ok = patch_file(",
    "        root, 'hook/arm64/syscall_hook.c',",
    "        J.join(['        for (i = 0; i < 5; i++) {',",
    "                 '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',",
    "                 '            pr_info(\"y7s P41: slot %d -> stub %pS' + chr(92) + 'n\", stub_nrs[i], stub_fns[i]);',",
    "                 '        }']),",
    "        J.join(['        for (i = 0; i < 5; i++) {',",
    "                 '            ksu_syscall_table_hook(stub_nrs[i], (syscall_fn_t)stub_fns[i], NULL);',",
    "                 '            pr_info(\"y7s P41: slot %d -> stub %pS' + chr(92) + 'n\", stub_nrs[i], stub_fns[i]);',",
    "                 '            pr_info(\"y7s P43: slot %d readback=0x%lx (stub=0x%lx)' + chr(92) + 'n\",',",
    "                 '                    stub_nrs[i],',",
    "                 '                    (unsigned long)READ_ONCE(ksu_syscall_table[stub_nrs[i]]),',",
    "                 '                    (unsigned long)stub_fns[i]);',",
    "                 '        }',",
    "                 '    pr_info(\"y7s P43: slot 42 readback=0x%lx ni=0x%lx' + chr(92) + 'n\",',",
    "                 '        (unsigned long)READ_ONCE(ksu_syscall_table[42]),',",
    "                 '        ksu_koreloc_resolve(\"sys_ni_syscall\"));']),",
    "        'P43 slot readback prints')",
    '    return ok',
    '',
    '',
]
FUNC = J.join(src_lines)
open('build/_p43_check.py', 'w', encoding='utf-8', newline=J).write(FUNC + J + 'def main():' + J + '    pass' + J)
import ast
ast.parse(open('build/_p43_check.py', encoding='utf-8').read())
print('P43 template compiles OK')
s = s.replace('def main():', FUNC + 'def main():', 1)
s = s.replace('        do_p42_setresuid_debug,' + J,
              '        do_p42_setresuid_debug,' + J + '        do_p43_slot_readback,' + J, 1)
open(p, 'w', encoding='utf-8', newline=J).write(s)
print('P43 written into patch chain')
