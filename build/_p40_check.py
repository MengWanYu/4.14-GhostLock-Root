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


def main():
    pass
