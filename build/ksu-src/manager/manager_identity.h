#ifndef __KSU_H_MANAGER_IDENTITY
#define __KSU_H_MANAGER_IDENTITY

#include <linux/cred.h>
#include <linux/types.h>

#define KSU_INVALID_APPID -1
#define KSU_PER_USER_RANGE 100000
/* y7s-adapt P57: the vendor fork REORDERED task_struct (device
 * cred@0x640, donor 0x730) - donor-compiled current_cred() reads the
 * wrong task slot, so is_manager() was ALWAYS false and every ioctl
 * perm check denied (ksud GRANT_ROOT -> manager "not working").
 * Device-true cred pointer anchor: task+0x640 (P36-proven via the
 * pid1 repair); cred head matches donor (P36 gid@+8 verified). */
static inline const struct cred *y7s_dev_cred(void)
{
    const struct cred *y7s_c = *(const struct cred **)((const char *)current + 0x640UL);
    if ((unsigned long)y7s_c >= 0xffffff8000000000UL)
        return y7s_c;
    return NULL;
}

static inline uid_t y7s_dev_uid(void)
{
    const struct cred *y7s_c = y7s_dev_cred();
    if (y7s_c)
        return y7s_c->uid.val;
    return current_uid().val;
}

static inline uid_t y7s_dev_euid(void)
{
    const struct cred *y7s_c = y7s_dev_cred();
    if (y7s_c)
        return y7s_c->euid.val;
    return current_euid().val;
}


#ifdef CONFIG_KSU_DISABLE_MANAGER
static inline bool ksu_is_manager_appid_valid()
{
    return true;
}

static inline bool is_manager()
{
    return current_uid().val == 0;
}

static inline bool is_uid_manager(uid_t uid)
{
    return uid == 0;
}

static inline uid_t ksu_get_manager_appid()
{
    return 0;
}

static inline void ksu_set_manager_appid(uid_t appid)
{
    (void)appid;
}

static inline void ksu_invalidate_manager_uid()
{
}
#else
extern uid_t ksu_manager_appid; // DO NOT DIRECT USE

static inline bool ksu_is_manager_appid_valid()
{
    return ksu_manager_appid != KSU_INVALID_APPID;
}

static inline bool is_manager()
{
    return unlikely(ksu_manager_appid == y7s_dev_uid() % KSU_PER_USER_RANGE);
}

static inline bool is_uid_manager(uid_t uid)
{
    return unlikely(ksu_manager_appid == uid % KSU_PER_USER_RANGE);
}

static inline uid_t ksu_get_manager_appid()
{
    return ksu_manager_appid;
}

static inline void ksu_set_manager_appid(uid_t appid)
{
    ksu_manager_appid = appid;
}

static inline void ksu_invalidate_manager_uid()
{
    ksu_manager_appid = KSU_INVALID_APPID;
}
#endif

#endif // __KSU_H_MANAGER_IDENTITY
