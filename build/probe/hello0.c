/* No init function at all: do_init_module() must skip mod->init.  If even this
 * panics, the module's struct module layout does not match the kernel's. */
#include <linux/module.h>
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s probe: no init");
