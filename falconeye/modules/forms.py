# -*- coding: utf-8 -*-
"""自动表单发现: 解析页面 <form>, 提取 action/method/输入项, 自动做 POST 测试。"""
import re
from urllib.parse import urljoin

from . import injection, command_injection, path_traversal

FORM_RE = re.compile(r"<form[^>]*>(.*?)</form>", re.I | re.S)
INPUT_RE = re.compile(r"<(?:input|textarea|select)[^>]*?\bname\s*=\s*[\"']?([^\"'>\s]+)", re.I)


def discover_forms(url, html):
    """返回 [{action, method, inputs: [name, ...]}, ...]"""
    forms = []
    for m in FORM_RE.finditer(html or ""):
        form_tag = m.group(0)
        body = m.group(1)
        action = re.search(r"\baction\s*=\s*[\"']?([^\"'>\s]+)", form_tag, re.I)
        method = re.search(r"\bmethod\s*=\s*[\"']?([^\"'>\s]+)", form_tag, re.I)
        action_url = urljoin(url, action.group(1)) if action else url
        method_name = (method.group(1) or "GET").upper()
        inputs = list(dict.fromkeys(INPUT_RE.findall(body)))
        if inputs:
            forms.append({"action": action_url, "method": method_name, "inputs": inputs})
    return forms


def auto_test_forms(url, html, timeout=8):
    """发现表单并对其输入项自动做 XSS / 命令注入 / 路径穿越检测。"""
    findings = []
    for form in discover_forms(url, html):
        if form["method"] == "POST":
            data = {k: "x" for k in form["inputs"]}
            findings += injection.check_reflected_xss(form["action"], post_data=data, timeout=timeout)
            findings += command_injection.check_command_injection(form["action"], post_data=data, timeout=timeout)
            findings += path_traversal.check_path_traversal(form["action"], post_data=data, timeout=timeout)
        else:
            q = "&".join("%s=x" % k for k in form["inputs"])
            target = form["action"] + ("&" if "?" in form["action"] else "?") + q
            findings += injection.check_reflected_xss(target, timeout=timeout)
            findings += command_injection.check_command_injection(target, timeout=timeout)
            findings += path_traversal.check_path_traversal(target, timeout=timeout)
    return findings
