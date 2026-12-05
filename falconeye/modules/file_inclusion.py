# -*- coding: utf-8 -*-
"""文件包含检测: RFI(远程文件包含)通过回调服务器检测。

LFI(本地文件包含/任意读取)由 path_traversal 模块负责。
"""
import http.server
import random
import socket
import threading
import time

from .fuzz import split_params
from .httpclient import send_payload
from .finding import Finding

INCLUDE_PARAMS = [
    "page", "include", "file", "module", "template", "view",
    "content", "load", "require", "path", "doc", "dir", "name", "p",
]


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


def check_rfi(url, post_data=None, timeout=8, wait=2.0):
    findings = []
    token = "FalconEyeRFI%d" % random.randint(100000, 999999)
    port = _free_port()
    _Callback.hits = []
    server = http.server.HTTPServer(("127.0.0.1", port), _Callback)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    payload = "http://127.0.0.1:%d/%s" % (port, token)
    try:
        for method, base, params in split_params(url, post_data):
            for p in params:
                if p.lower() not in INCLUDE_PARAMS:
                    continue
                test = dict(params)
                test[p] = payload
                send_payload(base, method, test, timeout=timeout)
        time.sleep(wait)
        if any(token in h for h in _Callback.hits):
            findings.append(Finding(
                "high", "RFI (远程文件包含)",
                detail="目标服务器回连了注入的远程地址, 该参数疑似可远程包含文件",
                evidence="回调命中: /%s" % token,
                module="inclusion.rfi",
                suggestion="禁止包含远程资源, 对包含路径做白名单校验, 关闭 allow_url_include 等危险配置",
            ))
    finally:
        server.shutdown()
        server.server_close()
    return findings
