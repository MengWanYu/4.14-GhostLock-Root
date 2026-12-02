#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""vdso_ias_patch.py — linux-4.14 arm64 vdso/gettimeofday.S 的 clang 集成汇编器(IAS)兼容改写。

背景（y7s-adapt P1，2026-11-28）：
  4.14 的 arch/arm64/kernel/vdso/gettimeofday.S 大量使用 GNU as 的
  **关键字宏参数**（如 `seqcnt_check fail=1b`、`add_ts sec=.., nsec=..`）。
  NDK r27c 的 clang 18.0.3 集成汇编器不支持该语法，报
  `error: too many positional arguments`（见 build/logs/05-modules_prepare.log）。
  buildenv.sh 用 SKIP_VDSO_ASSEMBLY=1 跳过了 prepare 阶段的 vdso_prepare，
  但全量 vmlinux 构建绕不开 vdso 目录本身。

本脚本把 8 个带关键字参数的宏调用机械改写为**位置参数**（按 .macro 定义的
参数顺序展开），并把 `.macro clock_gettime_return, shift=0` 的默认值改掉
（所有调用点显式传参）。语义与 GNU as 的关键字映射一一等价，改写可 diff 验证。

用法（Git Bash，注意 MSYS_NO_PATHCONV=1）：
  MSYS_NO_PATHCONV=1 python tools/vdso_ias_patch.py <gettimeofday.S路径>
  （自动备份为 *.orig；文件是 LF，保持 LF 写回）

改写规则（宏名 -> 参数顺序）见 MACRO_PARAMS。
"""

import re
import shutil
import sys

# .macro 定义中的参数顺序（GNU as 关键字参数按名字映射到这些槽位）
MACRO_PARAMS = {
    'seqcnt_check': ['fail'],
    'syscall_check': ['fail'],
    'get_nsec_per_sec': ['res'],
    'get_clock_shifted_nsec': ['res', 'cycle_last', 'mult'],
    'get_ts_realtime': ['res_sec', 'res_nsec', 'clock_nsec', 'xtime_sec', 'xtime_nsec', 'nsec_to_sec'],
    'get_ts_clock_raw': ['res_sec', 'res_nsec', 'clock_nsec', 'nsec_to_sec'],
    'add_ts': ['sec', 'nsec', 'ts_sec', 'ts_nsec', 'nsec_to_sec'],
    'clock_gettime_return': ['shift'],
}

# 定义处带默认值的参数（本文件只有 clock_gettime_return 的 shift=0）
MACRO_DEFAULTS = {('clock_gettime_return', 'shift'): '0'}

DEF_RE = re.compile(r'^(\s*\.macro\s+)(\w+)\s*,?\s*(.*)$')
# 调用行：宏名后可以直接跟空格，也可以直接跟逗号（如 `clock_gettime_return, shift=1`）
CALL_RE = re.compile(r'^(\s*)(\w+)[ \t]*(?:,)?[ \t]*(.*)$')


def join_continuations(lines):
    """把以反斜杠结尾的行与其后续行合并为单条逻辑行（保留原始行号以便报告）。"""
    out = []
    i = 0
    while i < len(lines):
        logical = lines[i]
        start = i
        while logical.rstrip('\n').endswith('\\') and i + 1 < len(lines):
            i += 1
            logical = logical.rstrip('\n')[:-1].rstrip() + ' ' + lines[i].strip('\n').lstrip()
        out.append((start, logical))
        i += 1
    return out


def parse_args(argstr):
    """把宏调用参数串拆成 [(name_or_None, value)]；值里不含逗号（本文件如此）。"""
    args = []
    argstr = argstr.strip()
    if not argstr:
        return args
    for part in argstr.split(','):
        part = part.strip()
        if not part:
            continue
        if '=' in part:
            k, v = part.split('=', 1)
            args.append((k.strip(), v.strip()))
        else:
            args.append((None, part))
    return args


def rewrite(path):
    with open(path, 'rb') as f:
        raw = f.read().decode('utf-8', errors='replace')
    lines = raw.split('\n')

    # 1) 处理宏定义行：`.macro clock_gettime_return, shift=0` -> `.macro clock_gettime_return shift`
    for idx, ln in enumerate(lines):
        m = DEF_RE.match(ln)
        if not m or ln.strip().startswith('#'):
            continue
        _, name, rest = m.groups()
        if name not in MACRO_PARAMS:
            continue
        rest2 = rest
        for pname, dflt in MACRO_DEFAULTS.items():
            if pname[0] == name:
                # 只去掉默认值、保留参数名：`shift=0` -> `shift`
                rest2 = re.sub(r'\b%s\s*=\s*\S+' % re.escape(pname[1]), pname[1], rest2)
        rest2 = re.sub(r',\s*,', ',', rest2).strip(', \t')
        rest2 = rest2.strip()
        new = '%s%s %s' % (m.group(1), name, rest2)
        new = new.rstrip() if not rest2 else new
        if new != ln:
            print('def  L%-4d %s  =>  %s' % (idx + 1, ln.strip(), new.strip()))
            lines[idx] = new

    # 2) 处理宏调用行（含续行合并）
    joined = join_continuations(lines)
    # 重建：按起始行号写回
    new_lines = list(lines)
    consumed = set()
    for start, logical in joined:
        m = CALL_RE.match(logical)
        if not m:
            continue
        indent, name, argstr = m.group(1), m.group(2), m.group(3) or ''
        if name not in MACRO_PARAMS or logical.lstrip().startswith('.macro'):
            continue
        # 换算这条逻辑行覆盖了哪些物理行
        nphys = 1
        j = start
        while lines[j].rstrip('\n').endswith('\\') and j + 1 < len(lines):
            nphys += 1
            j += 1
        if not ('=' in argstr or name == 'clock_gettime_return'):
            continue  # 纯位置参数调用，无需改写
        args = parse_args(argstr)
        if not any(k is not None for k, _ in args):
            # 全部是位置参数，只有 clock_gettime_return 需要补默认
            if name == 'clock_gettime_return':
                vals = [v for _, v in args] or [MACRO_DEFAULTS[(name, 'shift')]]
                new_call = '%s%s %s' % (indent, name, ', '.join(vals))
                new_lines[start] = new_call
                for k in range(start + 1, start + nphys):
                    new_lines[k] = None
                    consumed.add(k)
            continue
        params = MACRO_PARAMS[name]
        slots = {}
        pos_i = 0
        for k, v in args:
            if k is not None:
                if k not in params:
                    raise SystemExit('未知参数名 %s (宏 %s): %r' % (k, name, argstr))
                slots[k] = v
            else:
                while pos_i < len(params) and params[pos_i] in slots:
                    pos_i += 1
                if pos_i >= len(params):
                    raise SystemExit('位置参数溢出 (宏 %s): %r' % (name, argstr))
                slots[params[pos_i]] = v
                pos_i += 1
        vals = []
        for p in params:
            if p in slots:
                vals.append(slots[p])
            elif (name, p) in MACRO_DEFAULTS:
                vals.append(MACRO_DEFAULTS[(name, p)])
            else:
                raise SystemExit('缺少参数 %s (宏 %s): %r' % (p, name, argstr))
        new_call = '%s%s %s' % (indent, name, ', '.join(vals))
        print('call L%-4d %s  =>  %s' % (start + 1, ' '.join(logical.split()), new_call.strip()))
        new_lines[start] = new_call
        for k in range(start + 1, start + nphys):
            new_lines[k] = None
            consumed.add(k)

    final = [l for l in new_lines if l is not None]
    return '\n'.join(final)


def main():
    if len(sys.argv) != 2:
        raise SystemExit('用法: python vdso_ias_patch.py <gettimeofday.S>')
    path = sys.argv[1]
    backup = path + '.orig'
    try:
        with open(backup, 'rb') as f:
            pass
    except FileNotFoundError:
        shutil.copy2(path, backup)
        print('备份 -> %s' % backup)
    out = rewrite(path)
    with open(path, 'wb') as f:
        f.write(out.encode('utf-8'))
    print('改写完成 -> %s' % path)


if __name__ == '__main__':
    main()
