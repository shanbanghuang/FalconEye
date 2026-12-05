# -*- coding: utf-8 -*-
"""SSTI(服务端模板注入)检测。

思路: 用随机算术表达式作为 payload(如 {{7*7}}), 若目标把输入交给模板引擎
渲染, 响应中会出现计算结果(49); 而原始 payload 本身不含该结果, 从而避免
"输入被原样反射回显"造成的误报。
"""
import random

from .fuzz import split_params
from .httpclient import send_payload
from .finding import Finding

# 可能把用户输入交给模板引擎的参数名
SSTI_PARAMS = [
    "template", "tpl", "page", "view", "name", "q", "query", "msg", "message",
    "content", "text", "data", "input", "title", "username", "nickname", "comment",
]

# (payload 模板, 结果计算函数) —— 覆盖常见模板引擎语法
ENGINES = [
    ("{{%d*%d}}", lambda a, b: str(a * b)),       # Jinja2 / Twig / Django(部分)
    ("${%d*%d}", lambda a, b: str(a * b)),        # FreeMarker / Velocity
    ("#{ %d*%d }", lambda a, b: str(a * b)),      # 部分模板语法
    ("<%%= %d*%d %%>", lambda a, b: str(a * b)),  # ERB / JSP
]


def check_ssti(url, post_data=None, timeout=8):
    findings = []
    for method, base, params in split_params(url, post_data):
        for p in params:
            if p.lower() not in SSTI_PARAMS:
                continue
            for tmpl, calc in ENGINES:
                a = random.randint(10, 90)
                b = random.randint(2, 9)
                expected = calc(a, b)
                payload = tmpl % (a, b)
                test = dict(params)
                test[p] = payload
                resp = send_payload(base, method, test, timeout=timeout)
                if expected in (resp.text or ""):
                    findings.append(Finding(
                        "high", "SSTI 模板注入 (参数 %s)" % p,
                        detail="payload `%s` 被模板引擎执行, 返回计算结果 %s" % (payload, expected),
                        evidence="%s (参数 %s)" % (resp.url, p),
                        module="injection.ssti",
                        suggestion="不要将用户输入直接交给模板引擎渲染, 使用白名单/安全沙箱上下文",
                    ))
                    break
    return findings
