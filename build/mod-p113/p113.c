/* y7s-adapt P113: drop the post-fs-data hook into /data/adb/modules/zygisksu/.
 * Module file ops run in the caller context (u:r:init:s0), which can write
 * /data/adb even with SELinux Enforcing. This breaks the loop:
 *   hook needs Permissive -> Permissive needs v9 -> v9 kills the daemon.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/dcache.h>
#include <linux/uaccess.h>

static const char payload[] =
	"#!/system/bin/sh\n"
	"LOG=/data/local/tmp/y7s-zn.log\n"
	"chmod 666 $LOG 2>/dev/null\n"
	"{\n"
	"echo \"=== pfd hook ran $(date) uptime=$(cat /proc/uptime) ===\"\n"
	"id\n"
	"echo 0 > /proc/sys/kernel/panic_on_oops 2>&1\n"
	"setenforce 0 2>&1\n"
	"echo \"pzo=$(cat /proc/sys/kernel/panic_on_oops 2>&1) se=$(getenforce 2>&1)\"\n"
	"umount /data/adb/modules/zygisksu 2>&1\n"
	"umount /data/adb/modules/zygisk_lsposed 2>&1\n"
	"echo \"--- start zygiskd detached ---\"\n"
	"setsid nohup /data/adb/modules/zygisksu/bin/zygiskd daemon </dev/null >> $LOG 2>&1 &\n"
	"sleep 4\n"
	"echo \"zn-daemon=$(ps -A 2>/dev/null | grep -c zn-daemon)\"\n"
	"for p in $(ps -A 2>/dev/null | grep -E \"zygote64$\" | awk '{print $2}'); do\n"
	"  cat /proc/$p/maps > /sdcard/zyg_old64.txt 2>/dev/null\n"
	"  echo \"old64=$p size=$(wc -c < /sdcard/zyg_old64.txt 2>/dev/null)\"\n"
	"done\n"
	"echo \"--- restart zygote ---\"\n"
	"setprop ctl.restart zygote 2>&1\n"
	"setprop ctl.restart zygote_secondary 2>&1\n"
	"echo \"restart sent uptime=$(cat /proc/uptime)\"\n"
	"sleep 15\n"
	"for p in $(ps -A 2>/dev/null | grep -E \"zygote64$\" | awk '{print $2}'); do\n"
	"  cat /proc/$p/maps > /sdcard/zyg_new64.txt 2>/dev/null\n"
	"  echo \"new64=$p size=$(wc -c < /sdcard/zyg_new64.txt 2>/dev/null) zygisk=$(grep -c -i zygisk /sdcard/zyg_new64.txt 2>/dev/null) lsposed=$(grep -c -i lsposed /sdcard/zyg_new64.txt 2>/dev/null)\"\n"
	"done\n"
	"chmod 666 /sdcard/zyg_new64.txt /sdcard/zyg_old64.txt 2>/dev/null\n"
	"echo \"=== hook done uptime=$(cat /proc/uptime) ===\"\n"
	"} >> $LOG 2>&1\n"
	"chmod 666 $LOG 2>/dev/null\n"
	"\n"
	;

static int y7s_p113_rc = -1;
module_param_named(rc, y7s_p113_rc, int, 0444);

static int __init y7s_p113_init(void)
{
	struct file *fp;
	loff_t pos = 0;
	int rc, n = sizeof(payload) - 1;
	fp = filp_open("/data/adb/modules/zygisksu/post-fs-data.sh",
		       O_WRONLY | O_CREAT | O_TRUNC, 0755);
	if (IS_ERR(fp)) {
		y7s_p113_rc = (int)PTR_ERR(fp);
		pr_err("y7s P113: open failed %ld"  "\n", PTR_ERR(fp));
		return 0;
	}
	rc = kernel_write(fp, payload, n, &pos);
	filp_close(fp, NULL);
	y7s_p113_rc = (rc == n) ? 0 : rc;
	pr_info("y7s P113: want=%d wrote=%d rc=%d"  "\n", n, rc, y7s_p113_rc);
	return 0;
}
static void __exit y7s_p113_exit(void) {}
module_init(y7s_p113_init);
module_exit(y7s_p113_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("y7s P113 drop post-fs-data hook");
