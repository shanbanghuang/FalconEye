# -*- coding: utf-8 -*-
"""基于 requests 的轻量 HTTP 客户端。

默认忽略自签名证书(便于测试本地靶场), 统一返回结构化的 Response 对象,
所有异常都被吞掉并返回 status=None, 方便上层模块自行判断。
支持通过 set_global_headers() 设置全局请求头(如 Cookie / Authorization)。
"""
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0 Safari/537.36 FalconEye/1.0"
)

# 全局自定义请求头(如 Cookie / Authorization), 由 CLI 入口通过 --cookie / -H 设置
GLOBAL_HEADERS = {}


def set_global_headers(headers):
    """设置全局请求头, 所有检测请求都会携带。"""
    GLOBAL_HEADERS.clear()
    GLOBAL_HEADERS.update(headers or {})


def merge_headers(extra=None):
    """合并默认 UA + 全局头 + 额外头, 返回完整请求头字典。"""
    h = {"User-Agent": DEFAULT_UA}
    h.update(GLOBAL_HEADERS)
    if extra:
        h.update(extra)
    return h


class Response:
    def __init__(self, status, headers, text, url):
        self.status = status          # int 或 None(请求失败)
        self.headers = headers or {}  # dict[str, str]
        self.text = text or ""        # str
        self.url = url


def http_get(url, timeout=8, allow_redirects=True):
    """发起 GET 请求, 返回 Response; 失败时 status 为 None。"""
    try:
        r = requests.get(
            url,
            timeout=timeout,
            verify=False,
            allow_redirects=allow_redirects,
            headers=merge_headers(),
        )
        return Response(r.status_code, dict(r.headers), r.text, r.url)
    except Exception:
        return Response(None, {}, "", url)


def send_payload(base, method, params, timeout=8):
    """按方法(GET/POST)发送带参数请求, 返回 Response。

    - GET:  参数拼接到 query string
    - POST: 参数放入请求体(application/x-www-form-urlencoded)
    """
    try:
        kw = dict(timeout=timeout, verify=False, allow_redirects=True,
                  headers=merge_headers())
        if method.upper() == "POST":
            r = requests.post(base, data=params, **kw)
        else:
            r = requests.get(base, params=params, **kw)
        return Response(r.status_code, dict(r.headers), r.text, r.url)
    except Exception:
        return Response(None, {}, "", base)
