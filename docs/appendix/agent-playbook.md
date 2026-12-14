# Agent Playbook

Operating procedure for delegating a 4.14 vendor-kernel adaptation to an agent.

> 中文正文，英文摘要见文末。English summary at the bottom.

## Prerequisites

Adaptation of a locked vendor kernel is constrained less by analysis than by throughput: one boot
validates one hypothesis, a boot cycle takes minutes, and the device may drop off USB or reset
during the cycle. An agent handles the bookkeeping and the repetition well. The judgement calls
remain with the operator.

Decide the following before the first session, and state them explicitly:

1. **Target serial number.** More than one device is usually attached. A wrong serial means
   operating on the wrong hardware.
2. **Hard restrictions.** Whether partitions may be written, whether `adb kill-server` is
   permitted, whether the kernel module may be unloaded, whether physical power cycling is
   available.
3. **Boot budget.** One boot equals one validation. Define the cycle length and the number of
   cycles per session.
4. **Settled findings.** Hand over the table below verbatim. Without it the agent re-derives
   conclusions that are already established.
5. **Deliverable format.** Log per cycle, commit per cycle, or both. State it precisely.

## Operating rules

```
Target:      <SERIAL> only. Never operate on any other attached device.
Transport:   all adb calls through the wrapper script; clear the device lock before each call;
             wrap every command in a timeout.
Prohibited:  fastboot, mtkclient/BROM, partition writes, module unload, adb kill-server,
             terminating keeper processes.
Display:     set screen_off_timeout to 7000 ms; restore and sleep the display after UI testing.
Crash:       copy /sys/fs/pstore/console-ramoops to a local directory immediately.
Cadence:     single shell command ≤ 300 s; one cycle ≤ 30 min; stop and write up when the
             hypothesis is resolved.
```

The last rule carries most of the value. An agent's default behaviour is to run the experiment
again; on this class of hardware each retry costs a full boot cycle and a reset risk. The
instruction must be to conclude, not to retry.

## Verified findings

The following are established for the reference target and should be supplied as prior context.

| Finding | Evidence |
|---|---|
| `task->cred` and `task->real_cred` are distinct; offsets `0x640` and `0x800` | `/proc/<pid>/status` still reports the original uid after a `cred`-only crown |
| `PTRACE_MODE_*_REALCREDS` resolves the caller through `current->real_cred` | Kernel-side matrix: `ATTACH` allowed, `ATTACH\|REALCREDS` denied |
| Direct credential-pointer assignment terminates the device; `commit_creds()` does not | Three assignment variants, three resets with identical signature |
| `escape_with_root_profile()` returns early when `cred->euid.val == 0` | `policy/app_profile.c`, early-return branch |
| KernelSU's `su` path yields real credentials | Same function ends with `commit_creds(cred)` |
| `CONFIG_MODVERSIONS` must be defeated by renaming, not by zeroing CRCs | Zeroing produces found-with-mismatch → `ENOEXEC` |
| `struct module.init` moves from `0x150` to `0x160` on this tree | Disassembly plus a single relocated reference |
| The KASLR slide is valid for one boot only | A cached image loads and immediately faults |
| Module delivery must use `/data/media/0/...` | `/sdcard/...` returns `rc=0` with an empty directory |
| `call_usermodehelper()` returning `256` means exit status 1 | `256` is the wait-status encoding of `exit(1)`; the child was denied by SELinux |
| A KernelSU LKM is not persistent; `service.d` depends on `ksud` | No `service.d` output exists on boots where KernelSU was never loaded |
| `/data/adb/ksud` run from `adb shell` is not elevated | Executes as uid 2000, `EACCES` on `/data/adb/ksu/bin` |
| The daemon parses `chmod` mode as decimal | `711` yields `0o1307` plus sticky; `0o711` requires `457` |
| Each request on the command channel must run in the background | A single blocking request occupies the poller permanently |

## Cycle structure

```
T+0    Read the previous cycle's "next step". Do not re-reconnoitre.
T+0    Compare /proc/uptime to confirm the device did not restart.
T+1    Start the bootstrap sequence; wait for its completion marker.
T+8    Bake and load the module for the current slide; confirm the load parameter.
T+12   Run the single experiment for this cycle.
T+25   Write the log entry and commit; record one line of next step.
T+30   Stop.
```

One experiment per cycle. Two concurrent changes make attribution impossible after a reset.

## Prompt template

```
Target: bring up <capability> on <SERIAL> (<model> / <kernel> / Android <version>).

Read before doing anything:
- README.md
- docs/PITFALLS.md
- docs/AGENT-PLAYBOOK.md

Known state:
- device: <uptime / KernelSU loaded or not / SELinux mode>
- previous cycle result: <one line>
- next step recorded last cycle: <one line>

Rules: the "Operating rules" section of the playbook applies in full.

Deliverables:
1. Findings written to the cycle log, with file-based evidence. Terminal output alone is not
   evidence.
2. One commit, with the project's standard trailer.
3. Final line of the log: "Next step: <one line>".

Stop when the hypothesis is resolved. Do not re-run for confidence.
```

## Anti-patterns

| Anti-pattern | Why it happens | Prevention |
|---|---|---|
| Repeated boot cycles hoping for a different outcome | A single attempt has a moderate success rate, inviting retries | State the hypothesis each cycle; if it cannot be validated, do not boot |
| Searching local storage for earlier findings | Prior conclusions are not in context | Persist findings to files, and read them first |
| Editing the kernel module speculatively | A build takes seconds, so iteration feels cheap | Write the expected output before loading; after loading, only compare |
| Changing several things at once | To save boot cycles | One change per cycle, otherwise a reset cannot be attributed |
| Treating "installed successfully" as "in effect" | An installer's success message reflects only its own step | Verify externally: `/proc/<pid>/maps`, `/proc/<pid>/status` |
| Running a blocking command on the command channel | The poller is single-threaded by design | Background every request; a blocked poller requires a reboot |

## Acceptance criteria

A conclusion must state what was read from an external observer, not what a tool reported.

```
Positive  real root:    /proc/self/status Uid line = 0 0 0 0
Negative  partial root: id shows uid=0 but the Uid line remains unchanged

Positive  KernelSU up:  /sys/module/kernelsu/parameters/dbg_rb readable, value 0
Negative  manager only: application installed, parameter not readable

Positive  module live:  grep -c zygisk /proc/<zygote_pid>/maps > 0
Negative  install only: manager success message, zero matches in maps
```

---

## English

Adapting a locked vendor kernel is limited by throughput rather than by analysis: one boot
validates one hypothesis, and each cycle carries a reset risk. Decide five things before starting —
target serial, hard restrictions, boot budget, settled findings, deliverable format — and state
them explicitly.

Two rules account for most of the value:

- **One experiment per boot.** Two concurrent changes make a reset impossible to attribute.
- **Stop when the hypothesis is resolved.** An agent's default is to run it once more; here, once
  more costs a full boot cycle.

Supply the verified-findings table as prior context, otherwise established conclusions are
re-derived. Acceptance criteria must be read from an external observer
(`/proc/<pid>/status`, `/proc/<pid>/maps`), never from an installer's success message.
