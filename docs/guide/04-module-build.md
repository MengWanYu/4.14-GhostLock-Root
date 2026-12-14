# 04 LKM 构建

> **阶段 4 / 9** ｜ 上一篇 [03 引导链](./03-bootstrap.md) ｜ 下一篇 [05 模块装载](./05-module-load.md)
> **本章产出**：一个打好补丁、能 `insmod` 的 `kernelsu.ko` 镜像。
> **预计**：1 小时

## 为什么需要四道手术

厂商 4.14 内核不是标准上游。直接把编好的 `.ko` 塞进去，会依次撞上四个互相独立的检查。
每个检查的表现都不是"报错"，而是 `ENOEXEC` 或静默重启——所以必须四道全做。

| 阻塞点 | 现象 | 修法 | 工具 |
|---|---|---|---|
| `CONFIG_MODVERSIONS=y`，CRC 表不匹配 | `insmod` 返回 `ENOEXEC`，无细节 | 改名使查表落空，内核只告警 | `tools/modpatch.py --junk` |
| `struct module.init` 结构体位置变更 | 装载失败，可能直接复位 | 把字段重定位到本机偏移 | `tools/modpatch.py --shift` |
| 符号未导出，`kptr_restrict` 使 `kallsyms` 对 root 也掩码 | `unknown symbol` | 烘绝对地址 | `tools/und_abs.py --slide` |
| 模块文件的 SELinux 标签 | `avc: denied` | 打包进带 `vendor_file` 标签的 ext2 镜像 | `tools/mk_ext2_xattr.py` |

**注意第一条的反面**：不要清零 CRC 值。清零会变成 found-with-mismatch，内核直接拒绝；
正确做法是**改名字让查表 miss**，走"无版本信息"分支，内核只 `pr_warn`。

## 步骤

### 1. 编译

```bash
bash scripts/mod_build.sh <模块名>
```

产物在 `build/mod-<模块名>/<模块名>.ko`。要求零 error、零 warning。

KSU 模块用 `scripts/ksu_build.sh`。签名常量与协议版本已经在 `build/ksu-src/Kbuild`
里钉好，**不需要额外传参数**，构建输出里核对这三行即可：

```
-- KernelSU version: 32525
-- KernelSU Manager signature size: 0x033b
-- KernelSU Manager signature hash: c1ceb9338fa240661e565603561d604652eabc6d06ee198eae382f3f66a14800
```

对不上会导致管理器显示「未安装」且无其他提示。详见 [产物复用](../reference/artifacts.md)。

### 2. 两道 patch

```bash
python tools/modpatch.py --junk \
  build/mod-<名>/<名>.ko build/mod-<名>/<名>-j.ko

python tools/modpatch.py --shift \
  build/mod-<名>/<名>-j.ko build/mod-<名>/<名>-y7s.ko 0x150 0x160
```

`0x150 0x160` 是本机的字段偏移，换机型要在 02 阶段重测。

预期输出：

```
junked N version entries -> ...
moved field 0x150 -> 0x160 (1 reloc) -> ...
```

### 3. 烘 slide（有未导出符号时）

用第 03 章记下的 slide base 算差值：

```bash
DELTA=$(python -c "print(hex(int('0x<slide_base>',16) - 0xffffff8009eaa630))")
python tools/und_abs.py --in build/mod-<名>/<名>-y7s.ko \
  --out build/mod-<名>/<名>-abs.ko --slide "$DELTA"
```

预期：`wrote ... (N bytes patched, size unchanged: True)`。

**slide 只在本次开机有效。** 装之前用 `/proc/uptime` 确认设备没重启过，否则模块会在错误地址执行。

### 4. 打包成镜像

```bash
python tools/mk_ext2_xattr.py \
  build/mod-<名>/<名>-abs.ko build/<名>.img \
  <名>-y7s.ko u:object_r:vendor_file:s0
```

预期：`built ... blocks=N payload=N B ... xattr=selinux=u:object_r:vendor_file:s0`。

镜像里的模块文件名必须和 `insmod` 时用的名字一致。

## 已有一键脚本

KSU 这一套已经封好：

```bash
bash scripts/rootload.sh <slide_base> <tag>
```

它依次做：烘 slide → 打包 → push → `loopmount` → `insmod` → 读 `dbg_rb` 验证。
第 05 章直接用这个。

## 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| `insmod` 报 `ENOEXEC` | 只做了 `--shift` 没做 `--junk`，或反之 | 两道都要做，顺序是 junk 先 |
| `insmod` 报 `unknown symbol` | 未导出符号没烘地址 | 回步骤 3 烘 slide |
| 装载后立刻崩 | slide 过期（设备中途重启过） | 重新读 slide，重新烘 |
| `mk_ext2_xattr.py` 找不到 payload | 文件名参数与镜像内文件名不一致 | 第三个参数写镜像内目标文件名 |

## 下一步

镜像就绪 → [05 模块装载](./05-module-load.md)。
