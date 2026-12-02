#include <linux/module.h>
#include <linux/stddef.h>
MODULE_LICENSE("GPL");
const unsigned long probe_off[8] = {
    offsetof(struct module, init),
    offsetof(struct module, exit),
    offsetof(struct module, name),
    sizeof(struct module),
    offsetof(struct module, state),
    offsetof(struct module, list),
    offsetof(struct module, mkobj),
    offsetof(struct module, core_layout),
};
static int __init off_init(void) { return 0; }
module_init(off_init);
