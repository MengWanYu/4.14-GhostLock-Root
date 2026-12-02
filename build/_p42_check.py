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


def main():
    pass
