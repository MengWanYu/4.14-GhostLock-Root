/* Empty init: exercises mod->init dispatch with no printk/relocations. */
#include <linux/module.h>
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s probe: empty init");
static int __init h1_init(void) { return 0; }
module_init(h1_init);
