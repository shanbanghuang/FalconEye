# -*- coding: utf-8 -*-
"""命令注入检测: 注入 echo 标记并检测回显。

注意: 基于回显的检测在"反射型"端点可能误报(标记被回显而非执行),
建议对命中的参数结合时间盲注(ping/sleep)二次确认。
"""
import random

from .fuzz import split_params
from .httpclient import send_payload
from .finding import Finding

# 只保留真正"像命令"的参数名, 避免通用名(如 name/query)在反射端点误报
CMD_PARAMS = [
    "cmd", "command", "exec", "shell", "ping", "host", "ip", "addr",
    "domain", "target", "run", "do", "action",
]


def check_command_injection(url, post_data=None, timeout=10):
    findings = []
    marker = "FalconEyeCmd%d" % random.randint(100000, 999999)
    payloads = [
        "x & echo %s" % marker,   # Windows cmd
        "x | echo %s" % marker,   # Windows cmd
        "x; echo %s" % marker,    # Unix shell
        "x$(echo %s)" % marker,   # Unix 命令替换
        "x`echo %s`" % marker,    # Unix 反引号
    ]
    for method, base, params in split_params(url, post_data):
        for p in params:
            if p.lower() not in CMD_PARAMS:
                continue
            for payload in payloads:
                test = dict(params)
                test[p] = payload
                resp = send_payload(base, method, test, timeout=timeout)
                if marker in (resp.text or ""):
                    findings.append(Finding(
                        "critical", "命令注入 (参数 %s)" % p,
                        detail="payload `%s` 触发了命令回显" % payload,
                        evidence=resp.url, module="injection.cmd",
                        suggestion="严禁拼接系统命令, 使用白名单 + 参数数组方式调用, 过滤特殊字符",
                    ))
                    break
    return findings
