# Pitfalls

Failure modes encountered while porting this toolkit, with the symptom that identifies each one
and the corresponding fix. Read this before the first device session; most entries cost a boot
cycle to rediscover.

## Credentials

| Symptom | Cause | Fix |
|---|---|---|
| `id` reports `uid=0`, but ptrace, `process_vm_writev` and `/proc/<pid>/status` still show the original uid | Only `task->cred` was modified; `real_cred` is a separate pointer that most privileged checks read | Use `commit_creds(prepare_kernel_cred(NULL))`, which writes both |
| Kernel panic immediately after the credential write, with the log line already flushed | Direct assignment to the credential pointer; reference counts and RCU are not maintained | Never assign the pointer directly; always go through `commit_creds()` |
| "scheduling while atomic" or a hang after a kprobe fires | `prepare_kernel_cred()` performs a `GFP_KERNEL` allocation and cannot run in atomic context | Prepare credentials in process context, or use `prepare_creds()` + field edits + `abort_creds()` |
| A process that is already `uid=0` never receives corrected `real_cred` from KernelSU | `escape_with_root_profile()` returns early on `cred->euid.val == 0` | Escape from a process whose effective uid is **not** zero, for example the manager app |

## Kernel address space

| Symptom | Cause | Fix |
|---|---|---|
| Wild pointer crash on the first memory operation after a reboot | The KASLR slide is valid for one boot only | Re-derive the slide every boot; verify `/proc/uptime` is monotonic against the measurement baseline |
| `kallsyms` returns zeros even as root | `kptr_restrict` is enforced on the vendor build | Obtain addresses from a leak or from a static disassembly, then bake them with `tools/und_abs.py --slide` |
| Module loads but executes at incorrect addresses | Slide changed between baking and loading | Bake and load inside the same boot; do not cache a module image across reboots |

## Kernel-module loading

| Symptom | Cause | Fix |
|---|---|---|
| `insmod` returns `ENOEXEC` with no further detail | `CONFIG_MODVERSIONS=y` and the CRC table does not match | `tools/modpatch.py --junk` — rename the version entries so lookups miss; the kernel then only warns. Do **not** zero the CRC values: a found-with-mismatch entry is rejected outright |
| Load fails silently and the device may reset | `struct module.init` occupies a different offset on the vendor tree | `tools/modpatch.py --shift <in> <out> 0x150 0x160` |
| `unknown symbol` at load despite the symbol existing | Symbol is not exported and cannot be resolved through `__ksymtab` | Resolve by absolute address via `tools/und_abs.py --slide`, or pin with `tools/patch_sym.py` |
| `avc: denied` on the module file | The module file carries no valid SELinux label for `insmod` | Package into an ext2 image with `u:object_r:vendor_file:s0` via `tools/mk_ext2_xattr.py` |
| Mount succeeds (`rc=0`) but the directory is empty | The image was referenced as `/sdcard/<name>.img` | Use `/data/media/0/<name>.img` |

## Device state and recovery

| Symptom | Cause | Fix |
|---|---|---|
| `rmmod` is unavailable; a failed experiment cannot be undone | The module cannot be unloaded on this configuration | One kernel experiment per boot. Do not attempt a second variant without a reboot |
| Hard reset with no new pstore record; the tail of `console-ramoops` belongs to an earlier boot | The reset came from the hardware watchdog, which does not write a crash dump | Treat "empty pstore + reboot" as a watchdog event; look for `kwdt_thread` in the previous record |
| Device resets a few minutes after a chain run is interrupted | An interrupted run leaves a keeper process driving a stale write pointer, which eventually trips the watchdog | Do not interrupt the chain mid-flight. If a run must be abandoned, allow the script to complete its cleanup |
| Device stops responding and requires physical power cycling | PreLoader state after an inappropriate zygote restart | Avoid `setprop ctl.restart zygote` on this platform |

## Command channels

| Symptom | Cause | Fix |
|---|---|---|
| The request/response channel stops responding and cannot be cancelled | The poller is single-threaded; a blocking request occupies it indefinitely | Run each request in a background subshell, and keep the poller loop itself free of blocking commands |
| Module install reports failure although the scripts ran | `exit` inside `customize.sh` short-circuits the installer | Return normally from `customize.sh` |
| `/data/adb/ksud <cmd>` from `adb shell` reports `EACCES` on `/data/adb/ksu/bin/...` | The binary is not elevated when invoked from an unprivileged shell | Use the manager path, which produces full credentials |
| `chmod` produces unexpected permissions | The daemon parses the mode argument as decimal | Pass the decimal form of the octal value: `0o711` → `457` |
| `adb shell` cannot list `/data/adb` | Directory mode is `0700 root` | `chmod /data/adb 457` to add the execute bit for other |
| Daemon returns `bad meta '-'` | Transport-level message framing failure on the kernel-module channel | Space requests out (multi-second gaps) and retry; a long idle period usually restores the channel |
| Client crashes with `UnicodeEncodeError` on non-ASCII output | Console encoding is not UTF-8 on the host | Set `PYTHONIOENCODING=utf-8` |

## KernelSU integration

| Symptom | Cause | Fix |
|---|---|---|
| KernelSU disappears after a reboot | The module is loaded into the running kernel and is not persistent | Re-run the bootstrap sequence each boot |
| `/data/adb/service.d/*.sh` never executes | Those scripts are invoked by `ksud`; without KernelSU loaded there is no caller | Load KernelSU first, then trigger the service stage |
| `call_usermodehelper()` returns `rc=256` with no output | `256` is the wait status for exit code 1; the child ran in the kernel SELinux domain and its file access was denied | Not a code defect. Perform the work from a userspace root context instead |

## Zygisk and framework modules

These are outside the scope of this repository. They are listed because the symptoms are
frequently misattributed to the credential layer.

| Symptom | Cause | Fix |
|---|---|---|
| The injector reports success but the target's maps contain no injected segment | Injection relies on `process_vm_writev`, which requires `PTRACE_MODE_ATTACH_REALCREDS`; a partially-rooted caller fails the check | Ensure the caller holds real credentials, not only `cred` |
| Module scripts are recognised but do nothing | The module's `post-fs-data.sh` was replaced by an experimental payload | Restore the upstream file and verify its checksum against the published archive |
| Zygote fails to start or the device resets after enabling the framework module | The module's SELinux rules were not applied, so `execmem` is unavailable to zygote | Apply the module's `sepolicy.rule` before enabling it |
