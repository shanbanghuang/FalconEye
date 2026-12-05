# -*- coding: utf-8 -*-
"""注入类检查: 反射型 XSS 检测(GET/POST) + 可选 sqlmap 深度 SQL 注入扫描。"""
import os
import re
import shutil
import subprocess
import sys
from urllib.parse import parse_qsl, urlparse

from .fuzz import split_params
from .httpclient import send_payload
from .finding import Finding

XSS_MARKER = "FalconEye7f3a"
XSS_PAYLOAD = XSS_MARKER + "\"><script>alert('falconeye')</script>"

# 无查询参数时, 用来探测反射点的常见参数名
COMMON_PARAMS = [
    "q", "s", "search", "keyword", "id", "page", "name",
    "url", "redirect", "next", "query", "text", "type",
    "cat", "category", "file", "path",
]


def check_reflected_xss(url, post_data=None, timeout=8):
    """向 GET/POST 参数注入标记, 检测是否原样回显(反射型 XSS)。"""
    findings = []
    pr = urlparse(url)

    # 已有参数(GET query 或 POST body)
    for method, base, params in split_params(url, post_data):
        for p in list(params.keys()):
            saved = params[p]
            params[p] = XSS_PAYLOAD
            resp = send_payload(base, method, params, timeout=timeout)
            body = resp.text or ""
            if XSS_PAYLOAD in body:
                findings.append(Finding(
                    "high", "反射型 XSS (%s 参数 %s)" % (method, p),
                    detail="注入的 <script> 被原样回显, 未做 HTML 编码",
                    evidence=resp.url, module="injection.xss",
                    suggestion="对输出做 HTML 上下文编码, 并配合 CSP",
                ))
            elif XSS_MARKER in body:
                findings.append(Finding(
                    "low", "%s 参数 %s 存在回显(部分编码)" % (method, p),
                    detail="标记被回显, 但 <script> 被过滤或编码",
                    evidence=resp.url, module="injection.xss",
                    suggestion="确认编码是否完整, 排查是否有绕过可能",
                ))
            params[p] = saved

    # 无任何参数时, 用常见参数名在 GET 上探测
    if not dict(parse_qsl(pr.query)) and not post_data:
        qs = {}
        for p in COMMON_PARAMS[:8]:
            qs[p] = XSS_PAYLOAD
            resp = send_payload(pr.geturl(), "GET", qs, timeout=timeout)
            if XSS_PAYLOAD in (resp.text or ""):
                findings.append(Finding(
                    "high", "疑似反射型 XSS (参数 %s)" % p,
                    detail="注入的 <script> 被原样回显, 未做 HTML 编码",
                    evidence=resp.url, module="injection.xss",
                    suggestion="对所有输出做上下文相关的 HTML 编码, 并配合 CSP",
                ))
                break
            qs.pop(p)
    return findings


def locate_sqlmap():
    """优先在 venv Scripts 目录下找 sqlmap, 再回退到 PATH。"""
    bindir = os.path.dirname(sys.executable)
    exe = "sqlmap.exe" if os.name == "nt" else "sqlmap"
    p = os.path.join(bindir, exe)
    if os.path.exists(p):
        return p
    return shutil.which("sqlmap")


def check_sqli(url, timeout=120):
    """调用 sqlmap 做深度 SQL 注入检测(较慢, 需显式开启)。"""
    findings = []
    sqlmap = locate_sqlmap()
    if not sqlmap:
        return findings, "未找到 sqlmap, 跳过 SQL 注入检查"
    cmd = [
        sqlmap, "-u", url, "--batch", "--level=1", "--risk=1",
        "--smart", "--flush-session", "--timeout=15",
    ]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=timeout, encoding="utf-8", errors="ignore")
        text = (out.stdout or "") + (out.stderr or "")
        pattern = re.compile(
            r"(?:Parameter:|GET parameter)[\'\" ]+([^\'\"\s]+).{0,120}?(injectable|vulnerable)",
            re.I,
        )
        seen = set()
        for m in pattern.finditer(text):
            param = m.group(1)
            if param in seen:
                continue
            seen.add(param)
            findings.append(Finding(
                "high", "SQL 注入 (sqlmap 确认, 参数 %s)" % param,
                detail="参数 %s 被确认为可注入" % param,
                evidence=url, module="injection.sqli",
                suggestion="使用参数化查询 / 预编译语句, 严禁字符串拼接 SQL",
            ))
        if not findings and ("is vulnerable" in text.lower() or "injectable" in text.lower()):
            findings.append(Finding(
                "high", "SQL 注入 (sqlmap 确认)",
                detail="sqlmap 输出包含可注入特征", evidence=url,
                module="injection.sqli",
                suggestion="使用参数化查询 / 预编译语句",
            ))
    except Exception as e:
        return findings, "sqlmap 执行异常: %s" % e
    return findings, None
