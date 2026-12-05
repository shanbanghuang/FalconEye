# -*- coding: utf-8 -*-
"""主动侦察模块: 目录/路径枚举(自实现多线程)与技术指纹识别。"""
import os
from concurrent.futures import ThreadPoolExecutor, as_completed

from .httpclient import http_get
from .finding import Finding

DEFAULT_WORDLIST = os.path.join(os.path.dirname(__file__), "..", "wordlists", "common.txt")

EXTENSIONS = (
    "", ".php", ".html", ".htm", ".js", ".json", ".txt", ".xml",
    ".bak", ".zip", ".env", ".sql", ".conf", ".log",
)

# 值得记录的 HTTP 状态码(404 之外基本都有信息价值)
INTERESTING_STATUS = {200, 204, 301, 302, 401, 403, 500}


def load_wordlist(path):
    words = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = line.strip().lstrip("/")
                if w and not w.startswith("#"):
                    words.append(w)
    except FileNotFoundError:
        pass
    return words


def _probe(base, path, timeout):
    url = base + "/" + path
    resp = http_get(url, timeout=timeout)
    if resp.status in INTERESTING_STATUS:
        return (path, resp.status, len(resp.text), url)
    return None


def brute_dirs(base, wordlist_path=None, threads=20, timeout=8):
    """多线程目录枚举, 返回 Finding 列表。"""
    base = base.rstrip("/")
    words = load_wordlist(wordlist_path or DEFAULT_WORDLIST)

    candidates = []
    for w in words:
        for ext in EXTENSIONS:
            candidates.append(w + ext)
    candidates = list(dict.fromkeys(candidates))  # 去重且保持顺序

    findings = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(_probe, base, c, timeout): c for c in candidates}
        for fut in as_completed(futures):
            r = fut.result()
            if not r:
                continue
            path, status, length, url = r
            sev = "medium" if status == 200 else "low"
            findings.append(Finding(
                sev, "发现路径 %s (HTTP %s)" % (path, status),
                detail="响应长度 %d 字节" % length,
                evidence=url, module="recon.dir",
                suggestion="检查该路径是否存在信息泄露或未授权访问",
            ))
    findings.sort(key=lambda f: f.evidence)
    return findings


def fingerprint(base, resp):
    """根据响应头 / Cookie / 页面内容做技术栈指纹。"""
    findings = []
    server = resp.headers.get("Server", "")
    powered = resp.headers.get("X-Powered-By", "")
    if server:
        findings.append(Finding("info", "Web 服务器指纹: %s" % server,
                                evidence=base, module="recon.fingerprint"))
    if powered:
        findings.append(Finding("info", "后端技术指纹: %s" % powered,
                                evidence=base, module="recon.fingerprint"))

    cookies = (resp.headers.get("Set-Cookie", "") or "").lower()
    cookie_sigs = {
        "PHPSESSID": "PHP",
        "JSESSIONID": "Java (JSP/Servlet)",
        "ASP.NET_SessionId": "ASP.NET",
        "laravel_session": "Laravel",
        "connect.sid": "Express / Node.js",
    }
    for sig, name in cookie_sigs.items():
        if sig.lower() in cookies:
            findings.append(Finding("info", "疑似技术栈(会话 Cookie): %s" % name,
                                    evidence=base, module="recon.fingerprint"))
            break

    body = (resp.text or "").lower()
    if "wp-content" in body or "wp-includes" in body:
        findings.append(Finding("info", "疑似技术栈: WordPress",
                                evidence=base, module="recon.fingerprint"))
    return findings
