# -*- coding: utf-8 -*-
"""CORS(跨域资源共享)配置错误检测。

思路: 带一个恶意 Origin 头发起请求, 检查响应 Access-Control-Allow-Origin
是否反射任意 Origin 或返回 *, 从而允许任意站点跨域读取该响应。
"""
import requests
import urllib3

from .finding import Finding
from .httpclient import merge_headers

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

EVIL_ORIGIN = "https://evil-falconeye.example.com"


def check_cors(url, timeout=8):
    findings = []
    try:
        r = requests.get(
            url, timeout=timeout, verify=False,
            headers=merge_headers({"Origin": EVIL_ORIGIN}),
        )
    except Exception:
        return findings

    acao = r.headers.get("Access-Control-Allow-Origin", "")
    if not acao:
        return findings
    allow_cred = r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"

    if acao == "*":
        if allow_cred:
            sev, msg = "high", "CORS 配置错误: 任意来源 + 允许携带凭证"
        else:
            sev, msg = "low", "CORS 配置过宽: Access-Control-Allow-Origin 返回 *"
    elif acao == EVIL_ORIGIN:
        if allow_cred:
            sev, msg = "high", "CORS 配置错误: 反射任意 Origin 且允许携带凭证"
        else:
            sev, msg = "medium", "CORS 配置错误: 反射任意 Origin"
    else:
        return findings

    findings.append(Finding(
        sev, msg,
        detail="带 Origin: %s 请求时, 响应返回 Access-Control-Allow-Origin: %s" % (EVIL_ORIGIN, acao),
        evidence=url,
        module="cors",
        suggestion="将允许的 Origin 收敛为白名单, 不要反射任意来源; 涉及凭证时严禁使用 *",
    ))
    return findings
