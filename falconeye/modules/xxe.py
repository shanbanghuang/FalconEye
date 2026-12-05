# -*- coding: utf-8 -*-
"""XXE(XML 外部实体注入)检测: 带外回调方式。

思路: 发送带外部实体的 XML, 实体指向本地回调服务器; 若目标解析 XML 时加载了
外部实体并回连回调地址, 即判定存在 XXE(类似 SSRF 的带外检测, 无文件回显依赖)。
"""
import http.server
import random
import socket
import threading
import time

from .fuzz import split_params
from .httpclient import send_payload
from .finding import Finding

XML_PARAMS = ["xml", "data", "payload", "body", "content", "input", "xxe", "request"]


class _Callback(http.server.BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):
        type(self).hits.append(self.path)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def check_xxe(url, post_data=None, timeout=8, wait=2.0):
    findings = []
    token = "FalconEyeXXE%d" % random.randint(100000, 999999)
    port = _free_port()
    _Callback.hits = []
    server = http.server.HTTPServer(("127.0.0.1", port), _Callback)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    dtd = "http://127.0.0.1:%d/%s" % (port, token)
    # payload 1: 通用外部实体 + 回显引用; payload 2: 参数化实体(盲 XXE)
    payloads = [
        '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "' + dtd + '">]><r>&xxe;</r>',
        '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY % p SYSTEM "' + dtd + '">%p;]><r/>',
    ]
    try:
        for method, base, params in split_params(url, post_data):
            for p in params:
                if p.lower() not in XML_PARAMS:
                    continue
                for pl in payloads:
                    test = dict(params)
                    test[p] = pl
                    send_payload(base, method, test, timeout=timeout)
        time.sleep(wait)
        if any(token in h for h in _Callback.hits):
            findings.append(Finding(
                "high", "XXE (XML 外部实体注入)",
                detail="目标解析 XML 时加载了外部实体并回连, 可进一步利用读取文件 / SSRF",
                evidence="回调命中: /%s" % token,
                module="injection.xxe",
                suggestion="禁用外部实体解析(resolve_entities=False / no_network), 使用安全解析配置",
            ))
    finally:
        server.shutdown()
        server.server_close()
    return findings
