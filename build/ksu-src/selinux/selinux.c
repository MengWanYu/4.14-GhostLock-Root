#include "selinux.h"
#include "linux/cred.h"
#include "infra/symbol_resolver.h" // y7s-adapt: ksu_koreloc_resolve
#include "linux/sched.h"
#include "objsec.h"
#include "linux/version.h"
#include "klog.h" // IWYU pragma: keep
#include "ksu.h"

/*
 * Cached SID values for frequently checked contexts.
 * These are resolved once at init and used for fast u32 comparison
 * instead of expensive string operations on every check.
 *
 * A value of 0 means "no cached SID is available" for that context.
 * This covers both the initial "not yet cached" state and any case
 * where resolving the SID (e.g. via security_secctx_to_secid) failed.
 * In all such cases we intentionally fall back to the slower
 * string-based comparison path; this degrades performance only and
 * does not cause a functional failure.
 */
static u32 cached_su_sid __read_mostly = 0;
static u32 cached_zygote_sid __read_mostly = 0;
static u32 cached_init_sid __read_mostly = 0;
static u32 cached_adbd_sid __read_mostly = 0;
u32 ksu_file_sid __read_mostly = 0;

static int transive_to_domain(const char *domain, struct cred *cred, bool clear_exec_sid)
{
    u32 sid;
    int error;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    struct task_security_struct *tsec;
#else
    struct cred_security_struct *tsec;
#endif
    /* y7s-adapt P62: cred->security == +0x78 is device-true three ways -
     * donor DWARF, the G4 device-measured layout, and the device's own
     * cred_has_capability deref (tsec->sid @ security+4). The P60c
     * "unverified layout" premise is void; restore the transition.
     * The BUILD_BUG_ON below keeps future donor/device drift fail-loud. */
    BUILD_BUG_ON(offsetof(struct cred, security) != 0x78);
    tsec = selinux_cred(cred);
    if (!tsec) {
        pr_err("tsec == NULL!\n");
        return -1;
    }
    error = security_secctx_to_secid(domain, strlen(domain), &sid);
    if (error) {
        pr_info("security_secctx_to_secid %s -> sid: %d, error: %d\n", domain, sid, error);
    }
    if (!error) {
        tsec->sid = sid;
        tsec->create_sid = 0;
        tsec->keycreate_sid = 0;
        tsec->sockcreate_sid = 0;
        if (clear_exec_sid) {
            tsec->exec_sid = 0;
        }
    }
    return error;
}

void setup_selinux(const char *domain, struct cred *cred)
{
    if (transive_to_domain(domain, cred, false)) {
        pr_err("transive domain failed.\n");
        return;
    }
}

/* y7s-adapt P35: ksu 域存在性旗标（无 sepolicy 引擎的机型永 false） */
bool ksu_domain_ok = false;
void setup_ksu_cred(void)
{
    if (transive_to_domain(KERNEL_SU_CONTEXT, ksu_cred, false)) {
        pr_err("setup ksu cred failed.\n");
        ksu_domain_ok = false;
    } else {
        ksu_domain_ok = true;
    }
}

void setenforce(bool enforce)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 19, 0)
#ifdef CONFIG_SECURITY_SELINUX_DEVELOP
    selinux_state.enforcing = enforce;
#endif
#else
    /* y7s-adapt P34: 本机 android-4.14 backport 是 struct selinux_state
     * @0xffffff80097eebf8（ro_after_init，运行期存活），enforcing 是 bool 字节
     * @state+1=0xffffff80097eebf9（avc_denied ldrb [x0,#1] 实证）。
     * 旧值 0xffffff8009951f54 是 __initdata 引导副本（selinux_init 读取后
     * free_initmem 释放→pte=0，见 dumps/p2abs11-pstore 窗口⑧崩溃）。 */
    bool *pe = (bool *)ksu_koreloc_resolve("selinux_enforcing");
    if (pe)
        *pe = enforce;
#endif
}

bool getenforce(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 19, 0)
#ifdef CONFIG_SECURITY_SELINUX_DISABLE
    if (selinux_state.disabled) {
        return false;
    }
#endif

#ifdef CONFIG_SECURITY_SELINUX_DEVELOP
    return selinux_state.enforcing;
#else
    return true;
#endif
#else
    /* y7s-adapt P34: selinux_state.enforcing（bool 字节，koreloc）；读不到按 enforcing 处理 */
    bool *pe = (bool *)ksu_koreloc_resolve("selinux_enforcing");
    if (!pe)
        return true;
    return *pe;
#endif
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 14, 0)
struct lsm_context {
    char *context;
    u32 len;
};

static int __security_secid_to_secctx(u32 secid, struct lsm_context *cp)
{
    return security_secid_to_secctx(secid, &cp->context, &cp->len);
}
static void __security_release_secctx(struct lsm_context *cp)
{
    security_release_secctx(cp->context, cp->len);
}
#else
#define __security_secid_to_secctx security_secid_to_secctx
#define __security_release_secctx security_release_secctx
#endif

/*
 * Initialize cached SID values for frequently checked SELinux contexts.
 * Called once after SELinux policy is loaded (post-fs-data).
 * This eliminates expensive string comparisons in hot paths.
 */
void cache_sid(void)
{
    int err;

    err = security_secctx_to_secid(KERNEL_SU_CONTEXT, strlen(KERNEL_SU_CONTEXT), &cached_su_sid);
    if (err) {
        pr_warn("Failed to cache kernel su domain SID: %d\n", err);
        cached_su_sid = 0;
    } else {
        pr_info("Cached su SID: %u\n", cached_su_sid);
    }

    err = security_secctx_to_secid(ZYGOTE_CONTEXT, strlen(ZYGOTE_CONTEXT), &cached_zygote_sid);
    if (err) {
        pr_warn("Failed to cache zygote SID: %d\n", err);
        cached_zygote_sid = 0;
    } else {
        pr_info("Cached zygote SID: %u\n", cached_zygote_sid);
    }

    err = security_secctx_to_secid(INIT_CONTEXT, strlen(INIT_CONTEXT), &cached_init_sid);
    if (err) {
        pr_warn("Failed to cache init SID: %d\n", err);
        cached_init_sid = 0;
    } else {
        pr_info("Cached init SID: %u\n", cached_init_sid);
    }

    err = security_secctx_to_secid(ADBD_CONTEXT, strlen(ADBD_CONTEXT), &cached_adbd_sid);
    if (err) {
        pr_warn("Failed to cache adbd SID: %d\n", err);
        cached_adbd_sid = 0;
    } else {
        pr_info("Cached adbd SID: %u\n", cached_adbd_sid);
    }

    err = security_secctx_to_secid(KSU_FILE_CONTEXT, strlen(KSU_FILE_CONTEXT), &ksu_file_sid);
    if (err) {
        pr_warn("Failed to cache ksu_file SID: %d\n", err);
        ksu_file_sid = 0;
    } else {
        pr_info("Cached ksu_file SID: %u\n", ksu_file_sid);
    }
}

/*
 * Fast path: compare task's SID directly against cached value.
 * Falls back to string comparison if cache is not initialized.
 */
static bool is_sid_match(const struct cred *cred, u32 cached_sid, const char *fallback_context)
{
    if (!cred) {
        return false;
    }
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    const struct task_security_struct *tsec = selinux_cred(cred);
#else
    const struct cred_security_struct *tsec = selinux_cred(cred);
#endif
    if (!tsec) {
        return false;
    }

    // Fast path: use cached SID if available
    if (likely(cached_sid != 0)) {
        return tsec->sid == cached_sid;
    }

    // Slow path fallback: string comparison (only before cache is initialized)
    struct lsm_context ctx;
    bool result;
    if (__security_secid_to_secctx(tsec->sid, &ctx)) {
        return false;
    }
    result = strncmp(fallback_context, ctx.context, ctx.len) == 0;
    __security_release_secctx(&ctx);
    return result;
}

bool is_task_ksu_domain(const struct cred *cred)
{
    return is_sid_match(cred, cached_su_sid, KERNEL_SU_CONTEXT);
}

bool is_ksu_domain(void)
{
    return is_task_ksu_domain(current_cred());
}

bool is_zygote(const struct cred *cred)
{
    return is_sid_match(cred, cached_zygote_sid, ZYGOTE_CONTEXT);
}

bool is_init(const struct cred *cred)
{
    return is_sid_match(cred, cached_init_sid, INIT_CONTEXT);
}

bool is_adbd(const struct cred *cred)
{
    return is_sid_match(cred, cached_adbd_sid, ADBD_CONTEXT);
}

void escape_to_root_for_adb_root(void)
{
    struct cred *cred = prepare_creds();
    if (!cred) {
        pr_err("Failed to prepare adbd's creds!\n");
        return;
    }

    if (transive_to_domain(KERNEL_SU_CONTEXT, cred, true)) {
        pr_err("transive domain failed.\n");
        abort_creds(cred);
        return;
    }
    commit_creds(cred);
}

/* ---- y7s-adapt P62 (begin): PD2157-style permissive_map degrade ----
 * 偏移证据链见 tools/ksu_414_patch.py do_p62_restore_domain 注释；断言集
 * tools/p62_offsets_probe.c（donor ss 头与设备 IDA 逐点一致）。 */
#include <linux/slab.h>
#include <linux/string.h>
#include "policydb.h"

struct y7s_selinux_ss {
	void *sidtab;                    /* 设备 +0x0（security_compute_av 链，不用） */
	struct policydb policydb;        /* 设备 +0x8 */
};
struct y7s_selinux_state {
	u8 _head[16];                    /* enforcing@+1(P34) checkreqprot@+2(G4) initialized@+3 */
	void *avc;                       /* 设备 +0x10（avc_has_perm） */
	struct y7s_selinux_ss *ss;       /* 设备 +0x18（security_compute_av） */
};

/* 文件域常量断言（4.14 BUILD_BUG_ON 是 do/while，文件域不可用） */
typedef char y7s_p62_assert_ss_off[1 - 2*!(offsetof(struct y7s_selinux_state, ss) == 24)];
typedef char y7s_p62_assert_pdb_off[1 - 2*!(offsetof(struct y7s_selinux_ss, policydb) == 8)];
typedef char y7s_p62_assert_permmap[1 - 2*!(offsetof(struct policydb, permissive_map) == 448)];
typedef char y7s_p62_assert_ptypes[1 - 2*!(offsetof(struct policydb, symtab) + sizeof(struct symtab) * SYM_TYPES + offsetof(struct symtab, table) == 56)];

static struct policydb *y7s_p62_policydb(void)
{
	unsigned long sa = ksu_koreloc_resolve("selinux_state");
	struct y7s_selinux_state *st;

	if (!sa)
		return NULL;
	st = (struct y7s_selinux_state *)sa;
	if (!st->ss)
		return NULL;
	return &st->ss->policydb;
}

/* xpad_perm4 p4_set_bit 的 384-bit 节点形态：新节点 kzalloc 满初始化后才
 * publish（ebitmap_get_bit 沿 next 链依赖序看到完整节点，免锁）。取舍：若
 * vivo 运行期重载 policy，kzalloc 节点会被内核 kmem_cache_free 释放——
 * 研究机上接受（PD2157 成品同款取舍）。 */
static int y7s_p62_set_perm_bit(struct ebitmap *map, u32 value)
{
	struct ebitmap_node *n, *prev = NULL, *neu;
	u32 ofs = value % EBITMAP_SIZE;
	u32 idx = ofs / BITS_PER_LONG;
	u64 bit = 1UL << (ofs % BITS_PER_LONG);

	for (n = map->node; n && n->startbit <= value; prev = n, n = n->next) {
		if (n->startbit + EBITMAP_SIZE > value) {
			n->maps[idx] |= bit;
			return 0;
		}
	}
	neu = kzalloc(sizeof(*neu), GFP_KERNEL);
	if (!neu)
		return -ENOMEM;
	neu->startbit = value - ofs;
	neu->maps[idx] = bit;
	neu->next = n;
	if (prev)
		prev->next = neu;
	else
		map->node = neu;
	if (neu->startbit + EBITMAP_SIZE > map->highbit)
		map->highbit = neu->startbit + EBITMAP_SIZE;
	return 0;
}

static u32 y7s_p62_find_type_value(struct policydb *db, const char *name)
{
	struct hashtab *h;
	u32 i;

	if (!db || !db->p_types.table)
		return 0;
	h = db->p_types.table;
	for (i = 0; i < h->size; i++) {
		struct hashtab_node *node;
		for (node = h->htable[i]; node; node = node->next) {
			struct type_datum *t;
			if (!node->key || !node->datum)
				continue;
			t = (struct type_datum *)node->datum;
			if (t->attribute)
				continue;
			if (!strcmp((const char *)node->key, name))
				return t->value;
		}
	}
	return 0;
}

void y7s_p62_setup_permissive(void)
{
	/* PD2157 docs/05 §6 域清单（+su/ksu 探测） */
	static const char *const y7s_p62_domains[] = {
		"init", "shell", "untrusted_app", "untrusted_app_25",
		"untrusted_app_27", "untrusted_app_29",
		"platform_app", "priv_app", "su", "ksu",
	};
	struct policydb *db = y7s_p62_policydb();
	u32 sid = 0;
	int err, set = 0, miss = 0, i;

	if (!db) {
		pr_err("y7s P62: selinux_state/policydb unresolved, permissive degrade NOT armed\n");
		return;
	}
	err = security_secctx_to_secid(KERNEL_SU_CONTEXT, strlen(KERNEL_SU_CONTEXT), &sid);
	if (!err && sid) {
		pr_info("y7s P62: ksu domain present sid=%u, transition primary, no degrade\n", sid);
		return;
	}
	pr_info("y7s P62: no ksu domain (err=%d sid=%u), arming permissive_map degrade\n", err, sid);
	for (i = 0; i < (int)ARRAY_SIZE(y7s_p62_domains); i++) {
		u32 v = y7s_p62_find_type_value(db, y7s_p62_domains[i]);
		if (!v) {
			pr_info("y7s P62: type '%s' miss\n", y7s_p62_domains[i]);
			miss++;
			continue;
		}
		if (y7s_p62_set_perm_bit(&db->permissive_map, v)) {
			pr_err("y7s P62: '%s' bit set FAILED\n", y7s_p62_domains[i]);
			miss++;
			continue;
		}
		pr_info("y7s P62: permissive bit '%s' = %u\n", y7s_p62_domains[i], v);
		set++;
	}
	pr_info("y7s P62: degrade armed set=%d miss=%d highbit=%u\n",
		set, miss, db->permissive_map.highbit);
	if (!set)
		pr_err("y7s P62: NO permissive bits set - escape lands in app/shell domain unpermissive\n");
}
/* ---- y7s-adapt P62 (end) ---- */
