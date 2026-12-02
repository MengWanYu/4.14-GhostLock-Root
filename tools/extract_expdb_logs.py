#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
expdb.img日志提取与分析工具
用于提取vivo手机异常数据库(expdb)中的日志信息并生成可读性文档
"""

import re
import os
import sys
import json
import argparse
from datetime import datetime
from collections import defaultdict

# 定义帮助信息
HELP_TEXT = """
╔═══════════════════════════════════════════════════════════════════════════╗
║                    expdb.img日志提取与分析工具                            ║
╚═══════════════════════════════════════════════════════════════════════════╝

功能说明:
  本工具用于从vivo手机的异常数据库(expdb.img)中提取日志信息，并生成可读性文档。
  支持多种过滤条件、上下文关联、多格式输出，帮助快速定位设备故障原因。

命令格式:
  python extract_expdb_logs.py [参数]

╔═══════════════════════════════════════════════════════════════════════════╗
║                          参数说明                                        ║
╚═══════════════════════════════════════════════════════════════════════════╝

必选参数:
  -i, --input     指定输入文件路径（必需）
                  示例: -i expdb.img

可选参数:
  -o, --output    指定输出文件路径
                  示例: -o report.html
                  不指定时自动生成带时间戳的文件名

  -t, --type      指定日志类型过滤（多个用逗号分隔）
                  可选值: error, crash, fatal, assert, bug, abort, exception,
                          timeout, warning, kernel, SELinux, R12, wake, sleep,
                          power, debug, info, all
                  默认值: all
                  示例: -t error,crash,fatal

  -k, --keyword   指定关键词过滤（多个用逗号分隔，不区分大小写）
                  示例: -k "panic,fatal,msdc"

  -c, --context   指定上下文条数（前后各N条日志），帮助定位问题
                  默认值: 0（不添加上下文）
                  示例: -c 3（前后各3条）

  -f, --format    指定输出格式
                  可选值: html, text, json
                  默认值: html
                  示例: -f text

  -l, --limit     指定输出日志条数限制
                  示例: -l 100（最多输出100条）

  -s, --sort      指定排序方式
                  可选值: time（按时间排序）, category（按分类排序）
                  默认值: category
                  示例: -s time

  -v, --verbose   显示详细处理信息
                  示例: -v

  -h, --help      显示此帮助信息

╔═══════════════════════════════════════════════════════════════════════════╗
║                          使用示例                                        ║
╚═══════════════════════════════════════════════════════════════════════════╝

基础用法:
  python extract_expdb_logs.py -i expdb.img
  python extract_expdb_logs.py -i expdb.img -o report.html

提取特定类型日志:
  python extract_expdb_logs.py -i expdb.img -t error,crash -f text

搜索关键词:
  python extract_expdb_logs.py -i expdb.img -k "panic,fatal" -c 3

综合示例:
  python extract_expdb_logs.py -i expdb.img -t error,crash -k "msdc" -c 3 -l 50 -f html -v

╔═══════════════════════════════════════════════════════════════════════════╗
║                          日志类型说明                                    ║
╚═══════════════════════════════════════════════════════════════════════════╝

  error      - 错误日志 (ERROR, ERR, fail)
  crash      - 崩溃日志 (crash, panic)
  fatal      - 致命错误 (FATAL)
  assert     - 断言失败 (ASSERT)
  bug        - Bug报告 (BUG)
  abort      - 中止日志 (ABORT)
  exception  - 异常信息 (EXCEPTION)
  timeout    - 超时日志 (TIMEOUT)
  warning    - 警告日志 (WARNING, WARN)
  kernel     - 内核日志 (kernel)
  SELinux    - SELinux日志
  R12        - R12模块日志
  wake       - 唤醒日志 (wake, wakesrc)
  sleep      - 睡眠日志 (sleep, sleep_count)
  power      - 电源管理 (power)
  debug      - 调试信息 (debug, debug_flag)
  info       - 一般信息 (INFO)
  all        - 所有类型

╔═══════════════════════════════════════════════════════════════════════════╗
║                          输出格式说明                                    ║
╚═══════════════════════════════════════════════════════════════════════════╝

  html       - HTML格式报告（可视化，支持展开/收起）
  text       - 纯文本格式（便于查看和搜索）
  json       - JSON格式（便于程序处理）

╔═══════════════════════════════════════════════════════════════════════════╝
"""

def print_help():
    """打印帮助信息"""
    print(HELP_TEXT)

def extract_ascii_strings(file_path, min_length=6):
    """提取文件中的ASCII字符串"""
    with open(file_path, 'rb') as f:
        content = f.read()
    
    strings = re.findall(b'[\\x20-\\x7E]{%d,}' % min_length, content)
    return [s.decode('ascii', errors='ignore') for s in strings]

def parse_log_entries(strings):
    """解析日志条目，提取时间戳和内容以及元数据"""
    log_entries = []
    timestamp_pattern = re.compile(r'^\d{2}:\d{2}:\d{2}\.\d{3,6}')
    date_pattern = re.compile(r'^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}')
    kernel_pattern = re.compile(r'^\[(\d+\.\d+)\]\s+\((\d+)\)\[(\d+):([^\]]+)\]')
    syslog_pattern = re.compile(r'^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+([\w.-]+)\s+([^:]+):\s*(.*)$')
    
    for idx, s in enumerate(strings):
        timestamp = None
        pid = None
        tid = None
        process = None
        hostname = None
        tag = None
        
        kernel_match = kernel_pattern.match(s)
        if kernel_match:
            timestamp = kernel_match.group(1)
            pid = kernel_match.group(2)
            tid = kernel_match.group(3)
            process = kernel_match.group(4)
            content = s[len(kernel_match.group()):].strip()
        else:
            syslog_match = syslog_pattern.match(s)
            if syslog_match:
                timestamp = syslog_match.group(1)
                hostname = syslog_match.group(2)
                tag = syslog_match.group(3)
                content = syslog_match.group(4)
            else:
                timestamp_match = timestamp_pattern.match(s)
                date_match = date_pattern.match(s)
                
                if timestamp_match:
                    timestamp = timestamp_match.group()
                    content = s[len(timestamp):].strip()
                elif date_match:
                    timestamp = date_match.group()
                    content = s[len(timestamp):].strip()
                else:
                    content = s
        
        log_entries.append({
            'index': idx,
            'timestamp': timestamp,
            'pid': pid,
            'tid': tid,
            'process': process,
            'hostname': hostname,
            'tag': tag,
            'content': content,
            'type': 'log'
        })
    
    return log_entries

def classify_logs(log_entries):
    """对日志进行分类"""
    categories = defaultdict(list)
    
    key_categories = {
        'error': ['error', 'Error', 'ERROR', 'ERR', 'fail', 'Fail', 'FAIL'],
        'crash': ['crash', 'Crash', 'CRASH', 'panic', 'Panic', 'PANIC'],
        'warning': ['warning', 'Warning', 'WARNING', 'WARN', 'Warn'],
        'fatal': ['fatal', 'Fatal', 'FATAL'],
        'assert': ['assert', 'Assert', 'ASSERT'],
        'bug': ['bug', 'BUG'],
        'abort': ['abort', 'Abort', 'ABORT'],
        'timeout': ['timeout', 'Timeout', 'TIMEOUT'],
        'exception': ['exception', 'Exception', 'EXCEPTION'],
        'kernel': ['kernel', 'Kernel', 'KERNEL'],
        'SELinux': ['SELinux', 'selinux'],
        'R12': ['R12_', 'R12_CCIF', 'r12'],
        'wake': ['wake', 'Wake', 'WAKE', 'wakesrc'],
        'sleep': ['sleep', 'Sleep', 'SLEEP', 'sleep_count'],
        'power': ['power', 'Power', 'POWER'],
        'debug': ['debug', 'Debug', 'DEBUG', 'debug_flag'],
        'info': ['INFO', 'info', 'Info'],
    }
    
    for entry in log_entries:
        content = entry['content'].lower()
        classified = False
        
        for category, keywords in key_categories.items():
            for keyword in keywords:
                if keyword.lower() in content:
                    entry['category'] = category
                    categories[category].append(entry)
                    classified = True
                    break
            if classified:
                break
        
        if not classified:
            entry['category'] = 'other'
            categories['other'].append(entry)
    
    return categories, log_entries

def filter_by_keywords(log_entries, keywords):
    """按关键词过滤日志"""
    if not keywords:
        return log_entries
    
    filtered = []
    keyword_list = [k.lower().strip() for k in keywords.split(',') if k.strip()]
    
    for entry in log_entries:
        content = entry['content'].lower()
        for keyword in keyword_list:
            if keyword in content:
                filtered.append(entry)
                break
    
    return filtered

def add_context(log_entries, filtered_entries, context_count):
    """为过滤后的日志添加上下文（前后各N条日志）"""
    if context_count <= 0:
        return filtered_entries
    
    match_indices = set(entry['index'] for entry in filtered_entries)
    all_indices = set(entry['index'] for entry in log_entries)
    
    context_indices = set()
    for idx in match_indices:
        for offset in range(-context_count, context_count + 1):
            context_idx = idx + offset
            if context_idx in all_indices:
                context_indices.add(context_idx)
    
    result = []
    for entry in log_entries:
        if entry['index'] in context_indices:
            entry['is_match'] = entry['index'] in match_indices
            result.append(entry)
    
    return result

def generate_html_report(categories, output_file, args):
    """生成HTML格式的报告"""
    generate_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    source_file = os.path.basename(args.input)
    
    total_count = sum(len(items) for items in categories.values())
    
    stats_items = [
        ('总日志数', total_count),
        ('错误日志', len(categories['error'])),
        ('崩溃日志', len(categories['crash'])),
        ('警告日志', len(categories['warning'])),
        ('致命错误', len(categories['fatal'])),
    ]
    
    stats_html = ""
    for label, value in stats_items:
        stats_html += f"""
        <div class="stat-item">
            <div class="stat-value">{value}</div>
            <div class="stat-label">{label}</div>
        </div>
        """
    
    category_order = ['error', 'crash', 'fatal', 'assert', 'bug', 'abort', 
                      'exception', 'timeout', 'warning', 'kernel', 'SELinux', 
                      'R12', 'wake', 'sleep', 'power', 'debug', 'info', 'other']
    
    severity_map = {
        'error': 'severity-error',
        'crash': 'severity-crash',
        'fatal': 'severity-fatal',
        'assert': 'severity-error',
        'bug': 'severity-error',
        'abort': 'severity-crash',
        'exception': 'severity-error',
        'timeout': 'severity-warning',
        'warning': 'severity-warning',
        'kernel': 'severity-info',
        'SELinux': 'severity-info',
        'R12': 'severity-info',
        'wake': 'severity-info',
        'sleep': 'severity-info',
        'power': 'severity-info',
        'debug': 'severity-info',
        'info': 'severity-info',
        'other': 'severity-other',
    }
    
    category_names = {
        'error': '错误日志',
        'crash': '崩溃日志',
        'fatal': '致命错误',
        'assert': '断言失败',
        'bug': 'Bug报告',
        'abort': '中止日志',
        'exception': '异常信息',
        'timeout': '超时日志',
        'warning': '警告日志',
        'kernel': '内核日志',
        'SELinux': 'SELinux日志',
        'R12': 'R12模块日志',
        'wake': '唤醒日志',
        'sleep': '睡眠日志',
        'power': '电源管理',
        'debug': '调试信息',
        'info': '一般信息',
        'other': '其他日志',
    }
    
    type_filter = args.type.split(',') if args.type else ['all']
    if 'all' not in type_filter:
        category_order = [c for c in category_order if c in type_filter]
    
    categories_html = ""
    for category in category_order:
        items = categories.get(category, [])
        if not items:
            continue
        
        if args.limit:
            items = items[:args.limit]
        
        if args.sort == 'time':
            items_sorted = sorted(items, key=lambda x: x['timestamp'] or 'Z')
        else:
            items_sorted = items
        
        log_items_html = ""
        for item in items_sorted:
            timestamp = item['timestamp'] or '无时间戳'
            content = item['content'][:1000] + '...' if len(item['content']) > 1000 else item['content']
            
            meta_info = []
            if item.get('pid'):
                meta_info.append(f"PID: {item['pid']}")
            if item.get('tid'):
                meta_info.append(f"TID: {item['tid']}")
            if item.get('process'):
                meta_info.append(f"进程: {item['process']}")
            if item.get('tag'):
                meta_info.append(f"标签: {item['tag']}")
            
            meta_html = f"<div class='log-meta'>{' | '.join(meta_info)}</div>" if meta_info else ""
            match_class = "match-highlight" if item.get('is_match') else ""
            
            log_items_html += f"""
            <li class="log-item {match_class}">
                <div class="log-timestamp">{timestamp}</div>
                {meta_html}
                <div class="log-content">{content}</div>
            </li>
            """
        
        categories_html += f"""
        <div class="category">
            <div class="category-header">
                <div class="category-icon {severity_map[category]}">{len(items)}</div>
                <span class="category-title">{category_names[category]}</span>
                <span class="category-count">{len(items)} 条</span>
                <span class="collapse-btn" onclick="toggleCategory('cat-{category}')">展开/收起</span>
            </div>
            <ul id="cat-{category}" class="log-list">
                {log_items_html}
            </ul>
        </div>
        """
    
    html_content = f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>expdb日志分析报告</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', 'Microsoft YaHei', sans-serif; background: #f5f5f5; padding: 20px; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ background: linear-gradient(135deg, #1a73e8 0%, #0d47a1 100%); color: white; padding: 24px; border-radius: 8px 8px 0 0; }}
        .header h1 {{ font-size: 24px; margin-bottom: 8px; }}
        .header p {{ opacity: 0.9; font-size: 14px; }}
        .filter-info {{ background: #fff3cd; border: 1px solid #ffeeba; padding: 12px; margin: 16px; border-radius: 4px; font-size: 14px; color: #856404; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 16px; padding: 20px; background: #f8f9fa; border-bottom: 1px solid #e0e0e0; }}
        .stat-item {{ text-align: center; }}
        .stat-value {{ font-size: 28px; font-weight: bold; color: #1a73e8; }}
        .stat-label {{ font-size: 12px; color: #666; margin-top: 4px; }}
        .category {{ padding: 20px; border-bottom: 1px solid #e0e0e0; }}
        .category:last-child {{ border-bottom: none; border-radius: 0 0 8px 8px; }}
        .category-header {{ display: flex; align-items: center; margin-bottom: 16px; }}
        .category-icon {{ width: 24px; height: 24px; border-radius: 50%; display: flex; align-items: center; justify-content: center; margin-right: 12px; font-weight: bold; color: white; }}
        .category-title {{ font-size: 18px; font-weight: 600; color: #333; }}
        .category-count {{ background: #f0f0f0; padding: 2px 8px; border-radius: 12px; font-size: 12px; color: #666; margin-left: auto; }}
        .log-list {{ list-style: none; max-height: 500px; overflow-y: auto; }}
        .log-item {{ padding: 12px; background: #fafafa; border-radius: 4px; margin-bottom: 8px; border-left: 4px solid #1a73e8; position: relative; }}
        .log-item:hover {{ background: #f0f4f8; }}
        .log-item.match-highlight {{ background: #e8f5e9; border-left-color: #28a745; }}
        .log-timestamp {{ color: #1a73e8; font-weight: 500; margin-bottom: 4px; font-family: monospace; font-size: 13px; }}
        .log-meta {{ font-size: 12px; color: #666; margin-bottom: 6px; padding: 4px 8px; background: #e8eef3; border-radius: 3px; display: inline-block; }}
        .log-content {{ color: #333; font-size: 14px; word-break: break-all; line-height: 1.5; }}
        .footer {{ text-align: center; padding: 16px; color: #999; font-size: 12px; }}
        .severity-error {{ background: #dc3545; }}
        .severity-crash {{ background: #ff5722; }}
        .severity-warning {{ background: #ffc107; color: #333 !important; }}
        .severity-fatal {{ background: #7b1fa2; }}
        .severity-info {{ background: #17a2b8; }}
        .severity-other {{ background: #6c757d; }}
        .collapse-btn {{ cursor: pointer; color: #1a73e8; font-size: 14px; margin-left: 8px; }}
        .hidden {{ display: none; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>📊 expdb日志分析报告</h1>
            <p>生成时间: {generate_time} | 源文件: {source_file}</p>
        </div>
        
        <div class="filter-info">
            <strong>过滤条件:</strong>
            {'类型: ' + args.type if args.type else '类型: 全部'} |
            {'关键词: ' + args.keyword if args.keyword else '关键词: 无'} |
            {'上下文: 前后各' + str(args.context) + '条' if args.context else '上下文: 无'} |
            {'限制: 前' + str(args.limit) + '条' if args.limit else '限制: 无'} |
            {'排序: ' + ('时间' if args.sort == 'time' else '分类')}
        </div>
        
        <div class="stats">
            {stats_html}
        </div>
        
        {categories_html}
        
        <div class="footer">
            <p>报告由 expdb日志提取工具 自动生成</p>
            <p style="margin-top: 8px; font-size: 11px;">
                <span style="color: #28a745;">🟢 绿色高亮</span> = 匹配的目标日志 | 
                <span style="color: #1a73e8;">🔵 蓝色边框</span> = 上下文日志
            </p>
        </div>
    </div>
    
    <script>
        function toggleCategory(categoryId) {{
            const list = document.getElementById(categoryId);
            list.classList.toggle('hidden');
        }}
    </script>
</body>
</html>'''
    
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(html_content)

def generate_text_report(categories, output_file, args):
    """生成纯文本格式的报告"""
    generate_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    source_file = os.path.basename(args.input)
    
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write('=' * 90 + '\n')
        f.write('                expdb日志分析报告\n')
        f.write('=' * 90 + '\n')
        f.write(f'生成时间: {generate_time}\n')
        f.write(f'源文件: {source_file}\n')
        f.write('-' * 90 + '\n')
        f.write('过滤条件:\n')
        f.write(f'  类型: {args.type if args.type else "全部"}\n')
        f.write(f'  关键词: {args.keyword if args.keyword else "无"}\n')
        f.write(f'  上下文: {"前后各" + str(args.context) + "条" if args.context else "无"}\n')
        f.write(f'  限制条数: {args.limit if args.limit else "无"}\n')
        f.write(f'  排序方式: {"时间" if args.sort == "time" else "分类"}\n')
        f.write('-' * 90 + '\n')
        
        f.write('统计概览:\n')
        total_count = sum(len(items) for items in categories.values())
        f.write(f'  总日志数: {total_count}\n')
        f.write(f'  错误日志: {len(categories["error"])}\n')
        f.write(f'  崩溃日志: {len(categories["crash"])}\n')
        f.write(f'  警告日志: {len(categories["warning"])}\n')
        f.write(f'  致命错误: {len(categories["fatal"])}\n')
        f.write('-' * 90 + '\n')
        
        category_order = ['error', 'crash', 'fatal', 'assert', 'bug', 'abort', 
                          'exception', 'timeout', 'warning', 'kernel', 'SELinux', 
                          'R12', 'wake', 'sleep', 'power', 'debug', 'info', 'other']
        
        category_names = {
            'error': '错误日志',
            'crash': '崩溃日志',
            'fatal': '致命错误',
            'assert': '断言失败',
            'bug': 'Bug报告',
            'abort': '中止日志',
            'exception': '异常信息',
            'timeout': '超时日志',
            'warning': '警告日志',
            'kernel': '内核日志',
            'SELinux': 'SELinux日志',
            'R12': 'R12模块日志',
            'wake': '唤醒日志',
            'sleep': '睡眠日志',
            'power': '电源管理',
            'debug': '调试信息',
            'info': '一般信息',
            'other': '其他日志',
        }
        
        type_filter = args.type.split(',') if args.type else ['all']
        if 'all' not in type_filter:
            category_order = [c for c in category_order if c in type_filter]
        
        for category in category_order:
            items = categories.get(category, [])
            if not items:
                continue
            
            if args.limit:
                items = items[:args.limit]
            
            if args.sort == 'time':
                items_sorted = sorted(items, key=lambda x: x['timestamp'] or 'Z')
            else:
                items_sorted = items
            
            f.write(f'\n【{category_names[category]}】({len(items)}条)\n')
            f.write('-' * 70 + '\n')
            
            for idx, item in enumerate(items_sorted, 1):
                timestamp = item['timestamp'] or '无时间戳'
                content = item['content'][:1200]
                
                meta_info = []
                if item.get('pid'):
                    meta_info.append(f"PID={item['pid']}")
                if item.get('tid'):
                    meta_info.append(f"TID={item['tid']}")
                if item.get('process'):
                    meta_info.append(f"进程={item['process']}")
                if item.get('tag'):
                    meta_info.append(f"标签={item['tag']}")
                
                meta_str = f" [{', '.join(meta_info)}]" if meta_info else ""
                match_marker = "[匹配]" if item.get('is_match') else "[上下文]"
                
                f.write(f'{idx:3d}. {match_marker} [{timestamp}]{meta_str}\n')
                f.write(f'    {content}\n')
                if idx < len(items_sorted):
                    f.write('-' * 70 + '\n')
        
        f.write('\n' + '=' * 90 + '\n')
        f.write('报告结束\n')
        f.write('=' * 90 + '\n')
        f.write('说明: [匹配] = 符合过滤条件的目标日志 | [上下文] = 相关上下文日志\n')

def generate_json_report(categories, output_file, args):
    """生成JSON格式的报告"""
    generate_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    source_file = os.path.basename(args.input)
    
    report = {
        'metadata': {
            'generate_time': generate_time,
            'source_file': source_file,
            'filter': {
                'type': args.type if args.type else 'all',
                'keyword': args.keyword if args.keyword else None,
                'context': args.context,
                'limit': args.limit,
                'sort': args.sort
            }
        },
        'statistics': {
            'total': sum(len(items) for items in categories.values()),
            'error': len(categories['error']),
            'crash': len(categories['crash']),
            'warning': len(categories['warning']),
            'fatal': len(categories['fatal'])
        },
        'categories': {}
    }
    
    category_order = ['error', 'crash', 'fatal', 'assert', 'bug', 'abort', 
                      'exception', 'timeout', 'warning', 'kernel', 'SELinux', 
                      'R12', 'wake', 'sleep', 'power', 'debug', 'info', 'other']
    
    category_names = {
        'error': '错误日志',
        'crash': '崩溃日志',
        'fatal': '致命错误',
        'assert': '断言失败',
        'bug': 'Bug报告',
        'abort': '中止日志',
        'exception': '异常信息',
        'timeout': '超时日志',
        'warning': '警告日志',
        'kernel': '内核日志',
        'SELinux': 'SELinux日志',
        'R12': 'R12模块日志',
        'wake': '唤醒日志',
        'sleep': '睡眠日志',
        'power': '电源管理',
        'debug': '调试信息',
        'info': '一般信息',
        'other': '其他日志',
    }
    
    type_filter = args.type.split(',') if args.type else ['all']
    if 'all' not in type_filter:
        category_order = [c for c in category_order if c in type_filter]
    
    for category in category_order:
        items = categories.get(category, [])
        if not items:
            continue
        
        if args.limit:
            items = items[:args.limit]
        
        if args.sort == 'time':
            items_sorted = sorted(items, key=lambda x: x['timestamp'] or 'Z')
        else:
            items_sorted = items
        
        report['categories'][category] = {
            'name': category_names[category],
            'count': len(items),
            'logs': items_sorted
        }
    
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

def main():
    """主函数"""
    # 检查是否需要显示帮助
    if len(sys.argv) == 1 or '-h' in sys.argv or '--help' in sys.argv or '/?' in sys.argv:
        print_help()
        return
    
    parser = argparse.ArgumentParser(
        description='expdb.img日志提取与分析工具',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        add_help=False  # 禁用默认帮助，使用自定义帮助
    )
    
    parser.add_argument('-i', '--input', required=False, help='指定输入文件路径')
    parser.add_argument('-o', '--output', help='指定输出文件路径')
    parser.add_argument('-t', '--type', default='all', help='指定日志类型过滤')
    parser.add_argument('-k', '--keyword', help='指定关键词过滤')
    parser.add_argument('-c', '--context', type=int, default=0, help='指定上下文条数')
    parser.add_argument('-f', '--format', default='html', choices=['html', 'text', 'json'], help='指定输出格式')
    parser.add_argument('-l', '--limit', type=int, help='指定输出日志条数限制')
    parser.add_argument('-s', '--sort', default='category', choices=['time', 'category'], help='指定排序方式')
    parser.add_argument('-v', '--verbose', action='store_true', help='显示详细信息')
    
    try:
        args = parser.parse_args()
    except SystemExit:
        # argparse解析失败时显示简短提示
        print("\n❌ 参数错误！")
        print("使用示例: python extract_expdb_logs.py -i expdb.img")
        print("输入 python extract_expdb_logs.py -h 查看详细帮助")
        sys.exit(1)
    
    # 检查必需参数
    if not args.input:
        print("\n❌ 缺少必需参数 -i/--input")
        print("使用示例: python extract_expdb_logs.py -i expdb.img")
        print("输入 python extract_expdb_logs.py -h 查看详细帮助")
        sys.exit(1)
    
    # 验证输入文件
    if not os.path.exists(args.input):
        print(f"\n❌ 文件不存在: {args.input}")
        print("请检查文件路径是否正确")
        sys.exit(1)
    
    # 自动生成输出文件名
    if not args.output:
        base_name = os.path.splitext(os.path.basename(args.input))[0]
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        args.output = f"{base_name}_{timestamp}.{args.format}"
    
    # 处理过程
    try:
        if args.verbose:
            print("📝 正在提取ASCII字符串...")
        strings = extract_ascii_strings(args.input)
        if args.verbose:
            print(f"   提取到 {len(strings)} 个字符串")
        
        if args.verbose:
            print("🔍 正在解析日志条目...")
        all_logs = parse_log_entries(strings)
        
        filtered_logs = all_logs
        if args.keyword:
            if args.verbose:
                print(f"🔎 正在按关键词过滤: {args.keyword}")
            filtered_logs = filter_by_keywords(all_logs, args.keyword)
            if args.verbose:
                print(f"   过滤后剩余 {len(filtered_logs)} 条日志")
        
        if args.context > 0:
            if args.verbose:
                print(f"📚 正在添加上下文（前后各{args.context}条）...")
            filtered_logs = add_context(all_logs, filtered_logs, args.context)
            if args.verbose:
                print(f"   添加上下文后共 {len(filtered_logs)} 条日志")
        
        if args.verbose:
            print("📊 正在分类日志...")
        categories, _ = classify_logs(filtered_logs)
        
        if args.verbose:
            print(f"📄 正在生成{args.format.upper()}格式报告...")
        
        if args.format == 'html':
            generate_html_report(categories, args.output, args)
        elif args.format == 'text':
            generate_text_report(categories, args.output, args)
        elif args.format == 'json':
            generate_json_report(categories, args.output, args)
        
        print(f"\n✅ 报告已成功生成: {args.output}")
        
    except Exception as e:
        print(f"\n❌ 发生错误: {str(e)}")
        print("请检查输入参数或文件是否正确")
        sys.exit(1)

if __name__ == '__main__':
    main()
