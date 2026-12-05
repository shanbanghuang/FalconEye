# -*- coding: utf-8 -*-
"""注入点提取共享工具: 从 URL(query) 与可选 POST body 中提取参数。"""
from urllib.parse import urlparse, parse_qsl, urlunparse


def split_params(url, post_data=None):
    """返回 [(method, base_url, params_dict), ...]。

    - GET:  提取 URL 中的 query 参数, base_url 为去掉 query 的地址
    - POST: 若提供了 post_data, 生成一个 POST 注入点
    """
    pr = urlparse(url)
    base = urlunparse((pr.scheme, pr.netloc, pr.path, pr.params, "", pr.fragment))
    points = []
    qs = dict(parse_qsl(pr.query))
    if qs:
        points.append(("GET", base, qs))
    if post_data:
        points.append(("POST", base, dict(post_data)))
    return points
