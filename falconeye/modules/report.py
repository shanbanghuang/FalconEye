# -*- coding: utf-8 -*-
"""报告生成模块: 输出 Markdown 与 HTML 两种格式。"""
import html
import time

from .finding import SEVERITY_LABEL, SEVERITY_COLOR, SEVERITY_ORDER


def _stats(findings):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def to_markdown(findings, target, meta=None):
    """生成 Markdown 报告文本。"""
    counts = _stats(findings)
    lines = [
        "# FalconEye 扫描报告",
        "",
        "- 目标: `%s`" % target,
        "- 生成时间: %s" % time.strftime("%Y-%m-%d %H:%M:%S"),
        "- 发现总数: %d" % len(findings),
    ]
    if meta:
        for k, v in meta.items():
            lines.append("- %s: %s" % (k, v))
    lines += [
        "",
        "## 概览",
        "",
        "| 严重 | 高危 | 中危 | 低危 | 信息 |",
        "|---|---|---|---|---|",
        "| %d | %d | %d | %d | %d |" % (
            counts.get("critical", 0), counts.get("high", 0), counts.get("medium", 0),
            counts.get("low", 0), counts.get("info", 0),
        ),
        "",
        "## 发现明细",
        "",
    ]
    ordered = sorted(findings, key=lambda f: (f.sort_key(), f.title))
    for i, f in enumerate(ordered, 1):
        lines.append("### %d. [%s] %s" % (i, SEVERITY_LABEL.get(f.severity, f.severity), f.title))
        lines.append("")
        if f.detail:
            lines.append("- 描述: %s" % f.detail)
        if f.evidence:
            lines.append("- 证据: `%s`" % f.evidence)
        if f.module:
            lines.append("- 来源: %s" % f.module)
        if f.suggestion:
            lines.append("- 建议: %s" % f.suggestion)
        lines.append("")
    return "\n".join(lines)


def to_html(findings, target, meta=None):
    """生成带样式的 HTML 报告。"""
    counts = _stats(findings)
    rows = []
    for f in sorted(findings, key=lambda f: (f.sort_key(), f.title)):
        color = SEVERITY_COLOR.get(f.severity, "#6b7280")
        label = SEVERITY_LABEL.get(f.severity, f.severity)
        rows.append(
            "<tr>"
            "<td><span class=\"sev\" style=\"background:%s\">%s</span></td>"
            "<td><strong>%s</strong><br><span class=\"detail\">%s</span></td>"
            "<td class=\"mono\">%s</td>"
            "<td>%s</td>"
            "</tr>" % (
                color, label,
                html.escape(f.title), html.escape(f.detail),
                html.escape(f.evidence), html.escape(f.suggestion),
            )
        )
    template = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>FalconEye 扫描报告</title>
<style>
  body { font-family: -apple-system, "Microsoft YaHei", sans-serif; margin: 32px; color: #1f2937; }
  h1 { border-bottom: 2px solid #e5e7eb; padding-bottom: 12px; }
  .meta { color: #6b7280; font-size: 14px; line-height: 1.6; }
  .stats { margin: 12px 0; }
  .stats span { display: inline-block; margin-right: 16px; font-weight: 600; }
  table { border-collapse: collapse; width: 100%; margin-top: 16px; }
  th, td { border: 1px solid #e5e7eb; padding: 10px 12px; text-align: left; vertical-align: top; font-size: 14px; }
  th { background: #f9fafb; }
  .sev { color: #fff; padding: 2px 8px; border-radius: 10px; font-size: 12px; white-space: nowrap; }
  .detail { color: #6b7280; }
  .mono { font-family: Consolas, monospace; font-size: 12px; word-break: break-all; color: #4b5563; }
</style>
</head>
<body>
<h1>FalconEye 扫描报告</h1>
<div class="meta">
  <div>目标: __TARGET__</div>
  <div>生成时间: __TIME__ &nbsp;·&nbsp; 发现总数: __TOTAL__</div>
</div>
<div class="stats">
  <span style="color:__C_CRITICAL__">严重 __N_CRITICAL__</span>
  <span style="color:__C_HIGH__">高危 __N_HIGH__</span>
  <span style="color:__C_MEDIUM__">中危 __N_MEDIUM__</span>
  <span style="color:__C_LOW__">低危 __N_LOW__</span>
  <span style="color:__C_INFO__">信息 __N_INFO__</span>
</div>
<table>
  <tr><th>等级</th><th>发现</th><th>证据</th><th>修复建议</th></tr>
  __ROWS__
</table>
</body>
</html>"""

    return (template
            .replace("__TARGET__", html.escape(target))
            .replace("__TIME__", time.strftime("%Y-%m-%d %H:%M:%S"))
            .replace("__TOTAL__", str(len(findings)))
            .replace("__C_CRITICAL__", SEVERITY_COLOR["critical"])
            .replace("__N_CRITICAL__", str(counts.get("critical", 0)))
            .replace("__C_HIGH__", SEVERITY_COLOR["high"])
            .replace("__N_HIGH__", str(counts.get("high", 0)))
            .replace("__C_MEDIUM__", SEVERITY_COLOR["medium"])
            .replace("__N_MEDIUM__", str(counts.get("medium", 0)))
            .replace("__C_LOW__", SEVERITY_COLOR["low"])
            .replace("__N_LOW__", str(counts.get("low", 0)))
            .replace("__C_INFO__", SEVERITY_COLOR["info"])
            .replace("__N_INFO__", str(counts.get("info", 0)))
            .replace("__ROWS__", "".join(rows)))
