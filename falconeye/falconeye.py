#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""FalconEye — 半自动 Web 漏洞扫描器 (v1.3)

面向"授权范围内"的安全测试、CTF、靶场练习与 SRC 报告辅助。

用法示例:
    python falconeye.py -u http://127.0.0.1:5000
    python falconeye.py -u http://127.0.0.1:5000 --all
    python falconeye.py -u http://127.0.0.1:5000/login --data "username=admin&password=x" --sqli
    python falconeye.py -u http://127.0.0.1:5000/upload --upload

合规声明:
    本工具仅用于测试你已获得明确授权的目标。
    未经授权对他人系统进行扫描/测试属于违法行为(刑法第 285 条)。
"""

import argparse
import os
import sys
from urllib.parse import parse_qsl, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules import (passive, recon, injection, ssrf, path_traversal,
                     command_injection, subdomain, forms, file_upload, file_inclusion,
                     open_redirect, ssti, cors, csrf, xxe, jsonp)
from modules.httpclient import http_get, set_global_headers
from modules.finding import SEVERITY_ORDER
from modules.report import to_markdown, to_html

BANNER = r"""
  ______    _                 ______
 |  ____|  | |               |  ____|
 | |__ __ _| | ___ ___  _ __ | |__   ___ _   _  ___
 |  __/ _` | |/ __/ _ \| '_ \|  __| / _ \ | | |/ _ \
 | | | (_| | | (_| (_) | | | | |___|  __/ |_| |  __/
 |_|  \__,_|_|\___\___/|_| |_|______\___|\__, |\___|
                                         __/ |
                                        |___/
        半自动 Web 漏洞扫描器 v1.3  (仅限授权目标)
"""


def build_parser():
    p = argparse.ArgumentParser(description="FalconEye 半自动 Web 漏洞扫描器(仅限授权目标)")
    p.add_argument("-u", "--url", required=True, help="目标 URL, 如 http://127.0.0.1:5000")
    p.add_argument("--data", default="", help="POST 请求体参数, 如 \"username=admin&password=x\"")
    p.add_argument("--skip-dirs", action="store_true", help="跳过目录枚举")
    p.add_argument("--skip-xss", action="store_true", help="跳过反射型 XSS 检测")
    p.add_argument("--sqli", action="store_true", help="启用 sqlmap 深度 SQL 注入检测(较慢)")
    p.add_argument("--ssrf", action="store_true", help="启用 SSRF 检测")
    p.add_argument("--lfi", action="store_true", help="启用路径穿越/本地文件读取检测")
    p.add_argument("--cmd", action="store_true", help="启用命令注入检测")
    p.add_argument("--rfi", action="store_true", help="启用 RFI(远程文件包含)检测")
    p.add_argument("--forms", action="store_true", help="自动发现页面表单并测试其参数")
    p.add_argument("--upload", action="store_true", help="对给定 URL 做文件上传校验检测")
    p.add_argument("--subdomain", action="store_true", help="对目标域名做子域名枚举")
    p.add_argument("--redirect", action="store_true", help="启用开放重定向检测")
    p.add_argument("--ssti", action="store_true", help="启用 SSTI 模板注入检测")
    p.add_argument("--cors", action="store_true", help="启用 CORS 配置错误检测")
    p.add_argument("--csrf", action="store_true", help="启用 CSRF 防护缺失检测")
    p.add_argument("--xxe", action="store_true", help="启用 XXE 外部实体注入检测")
    p.add_argument("--jsonp", action="store_true", help="启用 JSONP 敏感信息泄露检测")
    p.add_argument("--all", action="store_true", help="启用全部检测(除 --upload 需指定上传端点)")
    p.add_argument("-t", "--threads", type=int, default=20, help="目录枚举线程数(默认 20)")
    p.add_argument("--timeout", type=int, default=8, help="单请求超时秒数(默认 8)")
    p.add_argument("--cookie", default="", help='请求 Cookie, 如 "sessionid=xxx"')
    p.add_argument("-H", "--header", action="append", default=[],
                   help='自定义请求头, 如 "Authorization: Bearer xxx", 可多次使用')
    p.add_argument("-o", "--out", default="reports", help="报告输出目录(默认 reports)")
    return p


def main():
    args = build_parser().parse_args()
    print(BANNER)

    target = args.url
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    post_data = dict(parse_qsl(args.data)) if args.data else None
    print("[*] 目标: %s\n" % target)

    # 设置全局请求头(登录态 / 授权)
    headers = {}
    if args.cookie:
        headers["Cookie"] = args.cookie
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    set_global_headers(headers)

    base_resp = http_get(target, timeout=args.timeout)
    if base_resp.status is None:
        print("[!] 无法连接目标, 请检查 URL / 目标是否在线。")
        sys.exit(1)
    print("[+] 连接成功: HTTP %d" % base_resp.status)

    findings = []

    # 被动检查 + 指纹
    findings += passive.check_security_headers(target, base_resp)
    findings += passive.check_banner(target, base_resp)
    findings += passive.check_directory_listing(target, base_resp)
    findings += passive.check_sensitive_files(target, timeout=args.timeout)
    findings += recon.fingerprint(target, base_resp)

    # 目录枚举
    if not args.skip_dirs:
        print("[*] 目录枚举中 (线程 %d)...\n" % args.threads)
        findings += recon.brute_dirs(target, threads=args.threads, timeout=args.timeout)

    # 反射型 XSS
    if not args.skip_xss:
        print("[*] 反射型 XSS 检测中...\n")
        findings += injection.check_reflected_xss(target, post_data=post_data, timeout=args.timeout)

    # 自动表单发现
    if args.forms or args.all:
        print("[*] 自动表单发现与测试中...\n")
        findings += forms.auto_test_forms(target, base_resp.text, timeout=args.timeout)

    # 子域名枚举
    if args.subdomain:
        domain = urlparse(target).hostname
        if domain:
            print("[*] 子域名枚举中 (%s)...\n" % domain)
            findings += subdomain.enumerate_subdomains(domain)

    # 注入类检测
    if args.cmd or args.all:
        print("[*] 命令注入检测中...\n")
        findings += command_injection.check_command_injection(target, post_data=post_data, timeout=args.timeout)
    if args.ssrf or args.all:
        print("[*] SSRF 检测中...\n")
        findings += ssrf.check_ssrf(target, post_data=post_data, timeout=args.timeout)
    if args.lfi or args.all:
        print("[*] 路径穿越检测中...\n")
        findings += path_traversal.check_path_traversal(target, post_data=post_data, timeout=args.timeout)
    if args.rfi or args.all:
        print("[*] RFI(远程文件包含)检测中...\n")
        findings += file_inclusion.check_rfi(target, post_data=post_data, timeout=args.timeout)
    if args.upload:
        print("[*] 文件上传检测中...\n")
        findings += file_upload.check_file_upload(target, timeout=args.timeout)
    if args.sqli or args.all:
        print("[*] sqlmap SQL 注入检测中(可能较慢)...\n")
        sqli_findings, err = injection.check_sqli(target)
        if err:
            print("[!] %s" % err)
        findings += sqli_findings

    # 新增检测模块
    if args.cors or args.all:
        print("[*] CORS 配置错误检测中...\n")
        findings += cors.check_cors(target, timeout=args.timeout)
    if args.csrf or args.all:
        print("[*] CSRF 防护缺失检测中...\n")
        findings += csrf.check_csrf(target, html=base_resp.text, timeout=args.timeout)
    if args.redirect or args.all:
        print("[*] 开放重定向检测中...\n")
        findings += open_redirect.check_open_redirect(target, post_data=post_data, timeout=args.timeout)
    if args.ssti or args.all:
        print("[*] SSTI 模板注入检测中...\n")
        findings += ssti.check_ssti(target, post_data=post_data, timeout=args.timeout)
    if args.xxe or args.all:
        print("[*] XXE 外部实体注入检测中...\n")
        findings += xxe.check_xxe(target, post_data=post_data, timeout=args.timeout)
    if args.jsonp or args.all:
        print("[*] JSONP 敏感信息泄露检测中...\n")
        findings += jsonp.check_jsonp(target, post_data=post_data, timeout=args.timeout)

    # 汇总
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
    print("\n" + "=" * 50)
    print("扫描完成, 发现汇总:")
    for s in ["critical", "high", "medium", "low", "info"]:
        print("  [%s] %d" % (labels[s], counts.get(s, 0)))
    print("=" * 50)

    # 生成报告
    os.makedirs(args.out, exist_ok=True)
    md_path = os.path.join(args.out, "report.md")
    html_path = os.path.join(args.out, "report.html")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(to_markdown(findings, target))
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(to_html(findings, target))
    print("\n[+] 报告已生成:")
    print("    Markdown: %s" % os.path.abspath(md_path))
    print("    HTML    : %s" % os.path.abspath(html_path))


if __name__ == "__main__":
    main()
