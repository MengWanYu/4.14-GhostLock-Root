/* y7s-adapt P85: smoke action-module delivery.
 *
 * Writes /data/adb/modules/y7s_smoke/{module.prop,action.sh} so the
 * manager's ksu://action deep link (ExecuteAction -> withNewRootShell ->
 * libksud.so module action -> exec_script) runs action.sh AS ROOT with a
 * FRESH su->ksud root shell - the only path that bypasses the manager's
 * stale-shell cache problem (superuser/module pages hang on a dead
 * cached libsu shell).
 *
 * action.sh drives the full module-install smoke suite via the official
 * ksud CLI (the same binary the manager UI uses):
 *   - y7s-smoke-test-module.zip (marker module)
 *   - zygisk-next-v1.5.3.zip
 *   - lsposed-v1.9.2-zygisk.zip
 * Output -> /sdcard/y7s_smoke_out.log
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/string.h>
#include <linux/kallsyms.h>

static int y7s_p85_rc = -1;

static const char y7s_prop[] =
    "id=y7s_smoke\n"
    "name=Y7S Smoke Runner\n"
    "version=v1.0\n"
    "versionCode=1\n"
    "author=MengWanYu\n"
    "description=One-shot module-install smoke runner\n";

static const char y7s_action[] =
    "#!/system/bin/sh\n"
    "OUT=/sdcard/y7s_smoke_out.log\n"
    "{\n"
    "echo \"=== y7s smoke action start $(date) uid=$(id) ===\"\n"
    "echo \"--- ksud version ---\"\n"
    "/data/adb/ksud --version 2>&1 | head -4\n"
    "echo \"--- modules before ---\"\n"
    "ls /data/adb/modules 2>&1\n"
    "echo \"--- install test module ---\"\n"
    "/data/adb/ksud module install /sdcard/y7s-smoke-test-module.zip 2>&1\n"
    "echo \"rc_test=$?\"\n"
    "echo \"--- install zygisk-next ---\"\n"
    "/data/adb/ksud module install /sdcard/zygisk-next-v1.5.3.zip 2>&1\n"
    "echo \"rc_zygisk=$?\"\n"
    "echo \"--- install lsposed ---\"\n"
    "/data/adb/ksud module install /sdcard/lsposed-v1.9.2-zygisk.zip 2>&1\n"
    "echo \"rc_lsposed=$?\"\n"
    "echo \"--- modules after ---\"\n"
    "ls /data/adb/modules 2>&1\n"
    "echo \"=== done $(date) ===\"\n"
    "} > $OUT 2>&1\n";

static int write_file(const char *path, const char *data, size_t len, umode_t mode)
{
    struct file *fp;
    loff_t off = 0;
    ssize_t ret;

    fp = filp_open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (IS_ERR(fp)) {
        pr_err("y7s P85: open %s failed: %ld\n", path, PTR_ERR(fp));
        return (int)PTR_ERR(fp);
    }
    ret = kernel_write(fp, data, len, &off);
    if (ret != len)
        pr_err("y7s P85: write %s ret=%zd\n", path, ret);
    filp_close(fp, NULL);
    return (ret == len) ? 0 : -EIO;
}

static int __init y7s_p85_init(void)
{
    int ret;
    /* ensure the module dir exists; ignore EEXIST */
    {
        struct file *fp = filp_open("/data/adb/modules", O_RDONLY | O_DIRECTORY, 0);
        if (IS_ERR(fp)) {
            pr_err("y7s P85: /data/adb/modules missing: %ld\n", PTR_ERR(fp));
            y7s_p85_rc = (int)PTR_ERR(fp);
            return 0;
        }
        filp_close(fp, NULL);
    }

    ret = write_file("/data/adb/modules/y7s_smoke/module.prop",
                     y7s_prop, sizeof(y7s_prop) - 1, 0644);
    if (ret) { y7s_p85_rc = ret; return 0; }

    ret = write_file("/data/adb/modules/y7s_smoke/action.sh",
                     y7s_action, sizeof(y7s_action) - 1, 0755);
    if (ret) { y7s_p85_rc = ret; return 0; }

    pr_info("y7s P85: smoke module delivered (prop %zuB, action %zuB)\n",
            sizeof(y7s_prop) - 1, sizeof(y7s_action) - 1);
    y7s_p85_rc = 0;
    return 0;
}
module_init(y7s_p85_init);

static void __exit y7s_p85_exit(void)
{
}
module_exit(y7s_p85_exit);

MODULE_LICENSE("GPL");
module_param_named(rc, y7s_p85_rc, int, 0444);
