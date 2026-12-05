# -*- coding: utf-8 -*-
"""SSRF(服务端请求伪造)检测: 本地回调服务器 + 唯一 token。

说明: 回调服务器监听 127.0.0.1, 仅当目标能访问本机时有效(如本地靶场)。
对公网目标请改用 Burp Collaborator / 自有 VPS 作为回调地址。
"""
import http.server
import random
import socket
import threading
import time

from .fuzz import split_params
from .httpclient import send_payload
from .finding import Finding

# 疑似接收 URL 的参数名
URL_PARAMS = [
    "url", "uri", "target", "src", "dest", "link", "host", "domain",
    "redirect", "next", "callback", "redirect_uri", "return_url",
    "image", "img", "file", "load", "fetch", "proxy", "path", "ref", "website",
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


def check_ssrf(url, post_data=None, timeout=8, wait=2.0):
    findings = []
    token = "FalconEyeSSRF%d" % random.randint(100000, 999999)
    port = _free_port()
    _Callback.hits = []
    server = http.server.HTTPServer(("127.0.0.1", port), _Callback)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    payload = "http://127.0.0.1:%d/%s" % (port, token)
    try:
        for method, base, params in split_params(url, post_data):
            for p in params:
                if p.lower() not in URL_PARAMS:
                    continue
                test = dict(params)
                test[p] = payload
                send_payload(base, method, test, timeout=timeout)
        time.sleep(wait)
        if any(token in h for h in _Callback.hits):
            findings.append(Finding(
                "high", "SSRF (服务端请求伪造)",
                detail="目标服务器主动回连了注入的内网地址, 说明该参数可被利用发起内网请求",
                evidence="回调命中: /%s" % token,
                module="injection.ssrf",
                suggestion="对 URL 参数做白名单校验, 禁止请求内网/回环地址, 限制协议与端口",
            ))
    finally:
        server.shutdown()
        server.server_close()
    return findings
