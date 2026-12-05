# -*- coding: utf-8 -*-
"""子域名枚举: 基于 DNS 解析。"""
import os
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from .finding import Finding

DEFAULT_WORDLIST = os.path.join(os.path.dirname(__file__), "..", "wordlists", "subdomains.txt")


def _resolve(host, timeout):
    try:
        socket.getaddrinfo(host, None, timeout=timeout)
        return True
    except Exception:
        return False


def enumerate_subdomains(domain, wordlist_path=None, threads=30, timeout=4):
    domain = domain.lower().strip()
    words = []
    try:
        with open(wordlist_path or DEFAULT_WORDLIST, "r", encoding="utf-8") as f:
            for line in f:
                w = line.strip()
                if w and not w.startswith("#"):
                    words.append(w)
    except FileNotFoundError:
        pass

    targets = ["%s.%s" % (w, domain) for w in words]

    def worker(host):
        return host if _resolve(host, timeout) else None

    found = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        for fut in as_completed([ex.submit(worker, t) for t in targets]):
            r = fut.result()
            if r:
                found.append(r)
    found.sort()
    return [Finding("info", "发现子域名: %s" % h, evidence=h, module="recon.subdomain") for h in found]
