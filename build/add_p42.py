# Add do_p42_setresuid_debug to tools/ksu_414_patch.py
p = 'tools/ksu_414_patch.py'
s = open(p, encoding='utf-8').read()
J = chr(10)

src_lines = [
    'def do_p42_setresuid_debug(root):',
    '    """P42: temporary verbose print in ksu_handle_setresuid - the P40 crown',
    '    (uid=10254) and P41 stubs landed but the manager fork produced no',
    '    "ksu fd installed" line. Print old/new/manager uid on every call to',
    '    see whether the stub fires at zygote forks at all and what new_uid',
    '    arrives for the manager package."""',
    '    J = chr(10)',
    "    ok = patch_file(",
    "        root, 'hook/setuid_hook.c',",
    "        J.join(['int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)',",
    "                 '{']),",
    "        J.join(['int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)',",
    "                 '{',",
    "                 '    pr_info(\"y7s P42: setresuid old=%d new=%d mgr=%d' + chr(92) + 'n\",',",
    "                 '            old_uid, new_uid, (int)ksu_get_manager_appid());']),",
    "        'P42 setresuid debug print')",
    '    return ok',
    '',
    '',
]
FUNC = J.join(src_lines)
open('build/_p42_check.py', 'w', encoding='utf-8', newline=J).write(FUNC + J + 'def main():' + J + '    pass' + J)
import ast
ast.parse(open('build/_p42_check.py', encoding='utf-8').read())
print('P42 template compiles OK')

s = s.replace('def main():', FUNC + 'def main():', 1)
s = s.replace('        do_p41_direct_table_backend,' + J,
              '        do_p41_direct_table_backend,' + J + '        do_p42_setresuid_debug,' + J, 1)
open(p, 'w', encoding='utf-8', newline=J).write(s)
print('P42 written into patch chain')
