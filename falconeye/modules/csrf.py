# -*- coding: utf-8 -*-
"""CSRF(跨站请求伪造)防护缺失检测。

思路: 解析页面中的 <form>, 对"状态变更"类操作(POST)检查是否携带 CSRF token
(隐藏字段)。若 POST 表单无任何 token 字段, 则提示存在被跨站伪造提交的风险。
"""
import re

from .httpclient import http_get
from .finding import Finding

TOKEN_RE = re.compile(
    r"csrf|token|_token|authenticity|xsrf|_csrf|__requestverification",
    re.IGNORECASE,
)

FORM_RE = re.compile(r"(<form\b[^>]*>)(.*?)</form>", re.IGNORECASE | re.DOTALL)
INPUT_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE | re.DOTALL)
NAME_RE = re.compile(r'name\s*=\s*["\']?([^"\'\s/>]+)', re.IGNORECASE)
METHOD_RE = re.compile(r'method\s*=\s*["\']?(get|post)', re.IGNORECASE)


def check_csrf(url, html=None, timeout=8):
    findings = []
    if html is None:
        resp = http_get(url, timeout=timeout)
        html = resp.text or ""
    for open_tag, form_body in FORM_RE.findall(html):
        method = "get"
        m = METHOD_RE.search(open_tag)
        if m:
            method = m.group(1).lower()
        if method != "post":
            continue
        has_token = False
        for inp in INPUT_RE.findall(form_body):
            nm = NAME_RE.search(inp)
            if nm and TOKEN_RE.search(nm.group(1)):
                has_token = True
                break
        if not has_token:
            findings.append(Finding(
                "medium", "CSRF 防护缺失(POST 表单)",
                detail="页面存在 POST 表单但未发现 CSRF token 字段, 存在被跨站伪造提交的风险",
                evidence=url,
                module="csrf",
                suggestion="为所有状态变更操作加入随机 CSRF token, 并校验 Origin/Referer",
            ))
            break
    return findings
