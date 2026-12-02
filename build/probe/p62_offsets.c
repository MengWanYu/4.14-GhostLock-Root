// P62 offset probe: assert donor (android-4.14-style) SELinux ss layouts == device IDA facts.
// Device evidence (kernel/vmlinux_y7s_A11.elf, IDA session):
//  - security_compute_av:      ebitmap_get_bit(ss+456) with policydb@ss+8  -> permissive_map@policydb+448
//  - string_to_context_struct: hashtab_search(policydb+56) for type        -> p_types.table@+56
//  - string_to_context_struct: type_datum value@0 read, attribute byte @+9 checked
//  - ebitmap_get_bit:          node.next@0, maps from node+8, startbit@node+56, 384 bits/node
//  - hashtab_search:           htable@0, size@8, hash_value@16, keycmp@24; node key@0 datum@8 next@16
//  - G4 device cred table:     uid@+4 gid@+8 euid@+0x14 security@+0x78
#include <linux/kconfig.h>
#include <generated/autoconf.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/flex_array.h>
#include "symtab.h"
#include "avtab.h"
#include "policydb.h"
#include "ebitmap.h"
#include "hashtab.h"
#include <linux/cred.h>

_Static_assert(offsetof(struct cred, uid) == 0x04, "cred.uid");
_Static_assert(offsetof(struct cred, gid) == 0x08, "cred.gid");
_Static_assert(offsetof(struct cred, euid) == 0x14, "cred.euid");
_Static_assert(offsetof(struct cred, security) == 0x78, "cred.security");
_Static_assert(offsetof(struct policydb, symtab) == 0x08, "policydb.symtab head is 8 bytes");
_Static_assert(sizeof(struct symtab) == 0x10, "symtab size");
_Static_assert(offsetof(struct policydb, symtab) + sizeof(struct symtab) * SYM_TYPES + offsetof(struct symtab, table) == 56, "p_types.table@policydb+56");
_Static_assert(offsetof(struct policydb, permissive_map) == 448, "permissive_map@policydb+448");
_Static_assert(EBITMAP_SIZE == 384, "384-bit ebitmap nodes (extended perms)");
_Static_assert(EBITMAP_UNIT_NUMS == 6, "6 map words per node");
_Static_assert(sizeof(struct ebitmap) == 0x10, "ebitmap size");
_Static_assert(offsetof(struct ebitmap_node, maps) == 8, "node maps@8");
_Static_assert(offsetof(struct ebitmap_node, startbit) == 56, "node startbit@56");
_Static_assert(sizeof(struct hashtab) == 0x20, "hashtab size");
_Static_assert(offsetof(struct hashtab, htable) == 0, "hashtab htable@0");
_Static_assert(offsetof(struct hashtab, size) == 8, "hashtab size@8");
_Static_assert(offsetof(struct hashtab, hash_value) == 16, "hashtab hash_value@16");
_Static_assert(offsetof(struct hashtab, keycmp) == 24, "hashtab keycmp@24");
_Static_assert(offsetof(struct hashtab_node, key) == 0, "node key@0");
_Static_assert(offsetof(struct hashtab_node, datum) == 8, "node datum@8");
_Static_assert(offsetof(struct hashtab_node, next) == 16, "node next@16");
_Static_assert(offsetof(struct type_datum, value) == 0, "type_datum.value@0");
_Static_assert(offsetof(struct type_datum, attribute) == 9, "type_datum.attribute@9");
_Static_assert(sizeof(struct type_datum) == 12, "type_datum size");

const char p62_probe_ok[] = "P62 offset probe: all device IDA facts asserted OK";
