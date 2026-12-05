# -*- coding: utf-8 -*-
"""JSONP 敏感信息泄露检测。

思路: 对疑似 JSONP 回调参数注入随机 token, 检查响应是否被 token(...) 包裹;
若包裹的 JSON 中含敏感字段(密码/手机号/邮箱/token 等), 判为敏感信息泄露。
若 URL 未带回调参数, 则直接对根路径追加 ?callback=token 探测一次。
"""
import random
from urllib.parse import urlparse, urlunparse

from .fuzz import split_params
from .httpclient import send_payload
from .finding import Finding

CALLBACK_PARAMS = ["callback", "cb", "jsonp", "jsonpcallback", "callbackfun"]

SENSITIVE_KEYS = [
    "password", "passwd", "pwd", "phone", "mobile", "email", "token",
    "session", "secret", "idcard", "identity", "salary",
]


def check_jsonp(url, post_data=None, timeout=8):
    findings = []
    token = "FalconEyeJSONP%d" % random.randint(100000, 999999)

    candidates = []  # (method, base, params)
    for method, base, params in split_params(url, post_data):
        for p in params:
            if p.lower() in CALLBACK_PARAMS:
                test = dict(params)
                test[p] = token
                candidates.append((method, base, test))
    # 未带回调参数时, 对根路径追加 callback 探测一次
    if not candidates:
        pr = urlparse(url)
        base = urlunparse((pr.scheme, pr.netloc, pr.path, pr.params, "", pr.fragment))
        candidates.append(("GET", base, {"callback": token}))

    for method, base, params in candidates:
        resp = send_payload(base, method, params, timeout=timeout)
        text = resp.text or ""
        # 严格判断: 响应去空白后必须以 token( 开头, 且括号后为 JSON 值,
        # 避免"页面任意位置反射 callback 值"造成的误报。
        stripped = text.lstrip()
        prefix = token + "("
        if not stripped.startswith(prefix):
            continue
        rest = stripped[len(prefix):].lstrip()
        if not rest or rest[0] not in '{"[0123456789"-':
            continue
        lower = text.lower()
        leaked = [k for k in SENSITIVE_KEYS if k in lower]
        if leaked:
            sev, msg = "medium", "JSONP 敏感信息泄露"
            detail = "响应被 %s(...) 包裹且含敏感字段: %s" % (token, ", ".join(leaked))
        else:
            sev, msg = "info", "JSONP 接口(存在跨域数据读取风险)"
            detail = "响应被 %s(...) 包裹, 任意站点可通过 <script> 标签跨域读取" % token
        findings.append(Finding(
            sev, msg,
            detail=detail,
            evidence=resp.url,
            module="jsonp",
            suggestion="JSONP 接口增加 Referer 校验或改用 CORS 白名单; 敏感数据严禁用 JSONP 输出",
        ))
        break
    return findings
