# -*- coding: utf-8 -*-
"""开放重定向(Open Redirect)检测。

思路: 对疑似"跳转目标"的参数注入外部域名, 关闭自动跟随重定向,
检查响应是否为 30x 且 Location 指向注入的外部域名, 从而避免误报。
"""
import requests
import urllib3

from .fuzz import split_params
from .finding import Finding
from .httpclient import merge_headers

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

REDIRECT_PARAMS = [
    "url", "uri", "next", "return", "returnurl", "return_url", "redirect",
    "redirect_uri", "redirecturl", "goto", "dest", "destination", "target",
    "rurl", "redir", "link", "callback", "continue", "out", "back", "referer",
]

EVIL_HOST = "evil-falconeye.example.com"


def check_open_redirect(url, post_data=None, timeout=8):
    findings = []
    payload = "https://%s/FalconEye" % EVIL_HOST
    for method, base, params in split_params(url, post_data):
        for p in params:
            if p.lower() not in REDIRECT_PARAMS:
                continue
            test = dict(params)
            test[p] = payload
            try:
                if method.upper() == "POST":
                    r = requests.post(base, data=test, timeout=timeout,
                                      verify=False, allow_redirects=False,
                                      headers=merge_headers())
                else:
                    r = requests.get(base, params=test, timeout=timeout,
                                     verify=False, allow_redirects=False,
                                     headers=merge_headers())
                loc = r.headers.get("Location", "")
                if 300 <= r.status_code < 400 and EVIL_HOST in loc:
                    findings.append(Finding(
                        "medium", "开放重定向 (参数 %s)" % p,
                        detail="参数可被利用跳转到任意外部站点(用于钓鱼/绕过 SSO 校验)",
                        evidence="%s -> Location: %s" % (r.url, loc),
                        module="open_redirect",
                        suggestion="对跳转目标做白名单校验, 只允许站内相对路径, 禁止外部域名跳转",
                    ))
                    break
            except Exception:
                continue
    return findings
