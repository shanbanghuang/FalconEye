# -*- coding: utf-8 -*-
"""文件上传检测: 上传带标记的测试文件, 检查是否可被直接访问(未校验类型/未重命名)。"""
import random
import re
from urllib.parse import urljoin

import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from .finding import Finding

UPLOAD_FIELDS = ["file", "upload", "image", "img", "avatar", "photo", "pic", "fileToUpload"]
UA = {"User-Agent": "FalconEye/1.2"}


def check_file_upload(url, timeout=10):
    """假设 url 是上传端点, 上传测试文件并检测其是否可被直接访问。"""
    findings = []
    marker = "FalconEyeUpload%d" % random.randint(100000, 999999)
    for field in UPLOAD_FIELDS:
        for fname in ("falconeye_test.txt", "falconeye_test.html"):
            files = {field: (fname, marker.encode("utf-8"), "text/plain")}
            try:
                r = requests.post(url, files=files, timeout=timeout,
                                  verify=False, allow_redirects=True, headers=UA)
            except Exception:
                continue
            links = re.findall(r'(?:href|src)\s*=\s*["\']?([^"\' >]+)', r.text, re.I)
            candidates = [urljoin(url, u) for u in links if fname in u or "upload" in u.lower() or "file" in u.lower()]
            for c in candidates:
                try:
                    r2 = requests.get(c, timeout=timeout, verify=False, headers=UA)
                except Exception:
                    continue
                if marker in (r2.text or ""):
                    findings.append(Finding(
                        "high", "文件上传缺少校验 (上传文件可被直接访问)",
                        detail="上传 %s 后可通过 %s 读取到文件内容" % (fname, c),
                        evidence=c, module="upload",
                        suggestion="限制上传类型/大小, 服务端重命名存储, 上传目录禁止脚本执行, 做 MIME 与内容双重校验",
                    ))
                    return findings
    return findings
