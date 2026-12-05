#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""FalconEye 桌面版入口 —— 可打包成 Windows 双击即用的 exe。

双击(无参数)  => 弹出图形界面, 按钮一键启动靶场 / 扫描 / 演示。
带参数        => 命令行模式(供图形界面内部以子进程调用):
    FalconEye.exe --lab                   启动自建靶场(127.0.0.1:5000)
    FalconEye.exe --scan <url> [参数...]   扫描指定目标
    FalconEye.exe --demo                  一键跑完整演示(启动靶场→扫描→出报告)
    FalconEye.exe --help                  帮助

合规: 仅用于测试已获得明确授权的目标(刑法第 285 条)。
"""
import argparse
import io
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from urllib.parse import parse_qsl, urlparse

# ---- 以下 import 仅供 PyInstaller 打包时静态收集依赖, 运行时不直接引用 ----
import flask      # noqa: F401
import requests   # noqa: F401
import urllib3     # noqa: F401
import sqlite3     # noqa: F401  (lab/app.py 动态加载时需要)

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "falconeye"))

from modules import (passive, recon, injection, ssrf, path_traversal,       # noqa: E402
                     command_injection, subdomain, forms, file_upload, file_inclusion,
                     open_redirect, ssti, cors, csrf, xxe, jsonp)             # noqa: E402
from modules.httpclient import http_get, set_global_headers                    # noqa: E402
from modules.finding import SEVERITY_ORDER                                    # noqa: E402
from modules.report import to_markdown, to_html                               # noqa: E402

BANNER = r"""
  ______    _                 ______
 |  ____|  | |               |  ____|
 | |__ __ _| | ___ ___  _ __ | |__   ___ _   _  ___
 |  __/ _` | |/ __/ _ \| '_ \|  __| / _ \ | | |/ _ \
 | | | (_| | | (_| (_) | | | | |___|  __/ |_| |  __/
 |_|  \__,_|_|\___\___/|_| |_|______\___|\__, |\___|
                                         __/ |
                                        |___/
        半自动 Web 漏洞扫描器 (桌面版)  仅限授权目标
"""


def resource_dir():
    """打包资源所在目录(frozen 时为解包目录)。"""
    if getattr(sys, "frozen", False):
        return getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    return _HERE


def app_dir():
    """exe 所在目录(用户双击运行的位置)。"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return _HERE


def data_dir():
    """数据/报告输出目录: 优先 exe 同目录, 不可写则回退用户主目录。"""
    base = app_dir()
    try:
        os.makedirs(os.path.join(base, "lab_data"), exist_ok=True)
        return base
    except Exception:
        return os.path.expanduser("~")


def fix_stdout():
    """--windowed 打包时 stdout/stderr 为 None, 子进程(CLI 模式)需重建以输出到管道。"""
    if sys.stdout is None:
        try:
            sys.stdout = io.TextIOWrapper(io.FileIO(1, "w"), encoding="utf-8", errors="replace")
        except Exception:
            sys.stdout = io.StringIO()
    if sys.stderr is None:
        try:
            sys.stderr = io.TextIOWrapper(io.FileIO(2, "w"), encoding="utf-8", errors="replace")
        except Exception:
            sys.stderr = sys.stdout


def wordlist_path(name):
    return os.path.join(resource_dir(), "falconeye", "wordlists", name)


def load_lab_app():
    """动态加载自建靶场 Flask app, 并把数据目录重定向到可写位置。"""
    import importlib.util
    lab_py = os.path.join(resource_dir(), "lab", "app.py")
    spec = importlib.util.spec_from_file_location("falconeye_lab", lab_py)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    files_dir = os.path.join(data_dir(), "lab_data", "files")
    os.makedirs(files_dir, exist_ok=True)
    builtin = os.path.join(resource_dir(), "lab", "files")
    if os.path.isdir(builtin):
        for fn in os.listdir(builtin):
            dst = os.path.join(files_dir, fn)
            if not os.path.exists(dst):
                try:
                    shutil.copy(os.path.join(builtin, fn), dst)
                except Exception:
                    pass
    mod.FILES_DIR = files_dir
    mod.DB_PATH = os.path.join(data_dir(), "lab_data", "users.db")
    mod.init_db()
    return mod.app


def build_scan_parser():
    p = argparse.ArgumentParser(prog="FalconEye scan", description="扫描目标(仅限授权)")
    p.add_argument("url", help="目标 URL, 如 http://127.0.0.1:5000")
    p.add_argument("--data", default="", help='POST 参数, 如 "username=admin&password=x"')
    p.add_argument("--skip-dirs", action="store_true", help="跳过目录枚举")
    p.add_argument("--skip-xss", action="store_true", help="跳过反射型 XSS 检测")
    p.add_argument("--sqli", action="store_true", help="启用 sqlmap 深度 SQL 注入(需外部 sqlmap)")
    p.add_argument("--ssrf", action="store_true", help="启用 SSRF 检测")
    p.add_argument("--lfi", action="store_true", help="启用路径穿越检测")
    p.add_argument("--cmd", action="store_true", help="启用命令注入检测")
    p.add_argument("--rfi", action="store_true", help="启用 RFI 检测")
    p.add_argument("--forms", action="store_true", help="自动发现表单并测试")
    p.add_argument("--upload", action="store_true", help="文件上传校验检测")
    p.add_argument("--subdomain", action="store_true", help="子域名枚举")
    p.add_argument("--redirect", action="store_true", help="开放重定向检测")
    p.add_argument("--ssti", action="store_true", help="SSTI 模板注入检测")
    p.add_argument("--cors", action="store_true", help="CORS 配置错误检测")
    p.add_argument("--csrf", action="store_true", help="CSRF 防护缺失检测")
    p.add_argument("--xxe", action="store_true", help="XXE 外部实体注入检测")
    p.add_argument("--jsonp", action="store_true", help="JSONP 敏感信息泄露检测")
    p.add_argument("--all", action="store_true", help="启用全部检测(除 --upload/--subdomain)")
    p.add_argument("-t", "--threads", type=int, default=20, help="目录枚举线程数(默认 20)")
    p.add_argument("--timeout", type=int, default=8, help="单请求超时秒数(默认 8)")
    p.add_argument("--cookie", default="", help='请求 Cookie, 如 "sessionid=xxx"')
    p.add_argument("-H", "--header", action="append", default=[],
                   help='自定义请求头, 如 "Authorization: Bearer xxx", 可多次使用')
    return p


def do_scan(target, args):
    """执行扫描, 返回 findings 列表; 目标无法连接时返回 None。"""
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    post_data = dict(parse_qsl(args.data)) if args.data else None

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
        return None

    findings = []
    findings += passive.check_security_headers(target, base_resp)
    findings += passive.check_banner(target, base_resp)
    findings += passive.check_directory_listing(target, base_resp)
    findings += passive.check_sensitive_files(target, timeout=args.timeout)
    findings += recon.fingerprint(target, base_resp)

    if not args.skip_dirs:
        findings += recon.brute_dirs(target, wordlist_path=wordlist_path("common.txt"),
                                     threads=args.threads, timeout=args.timeout)

    if not args.skip_xss:
        findings += injection.check_reflected_xss(target, post_data=post_data, timeout=args.timeout)

    if args.forms or args.all:
        findings += forms.auto_test_forms(target, base_resp.text, timeout=args.timeout)

    if args.subdomain:
        domain = urlparse(target).hostname
        if domain:
            findings += subdomain.enumerate_subdomains(domain, wordlist_path=wordlist_path("subdomains.txt"))

    if args.cmd or args.all:
        findings += command_injection.check_command_injection(target, post_data=post_data, timeout=args.timeout)
    if args.ssrf or args.all:
        findings += ssrf.check_ssrf(target, post_data=post_data, timeout=args.timeout)
    if args.lfi or args.all:
        findings += path_traversal.check_path_traversal(target, post_data=post_data, timeout=args.timeout)
    if args.rfi or args.all:
        findings += file_inclusion.check_rfi(target, post_data=post_data, timeout=args.timeout)
    if args.upload:
        findings += file_upload.check_file_upload(target, timeout=args.timeout)
    if args.sqli or args.all:
        sqli_findings, err = injection.check_sqli(target)
        if err:
            print("[!] %s" % err)
        findings += sqli_findings

    if args.cors or args.all:
        findings += cors.check_cors(target, timeout=args.timeout)
    if args.csrf or args.all:
        findings += csrf.check_csrf(target, html=base_resp.text, timeout=args.timeout)
    if args.redirect or args.all:
        findings += open_redirect.check_open_redirect(target, post_data=post_data, timeout=args.timeout)
    if args.ssti or args.all:
        findings += ssti.check_ssti(target, post_data=post_data, timeout=args.timeout)
    if args.xxe or args.all:
        findings += xxe.check_xxe(target, post_data=post_data, timeout=args.timeout)
    if args.jsonp or args.all:
        findings += jsonp.check_jsonp(target, post_data=post_data, timeout=args.timeout)
    return findings


def summarize(findings):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def print_summary(findings):
    labels = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
    print("\n" + "=" * 50)
    print("扫描完成, 发现汇总:")
    for s in ["critical", "high", "medium", "low", "info"]:
        print("  [%s] %d" % (labels[s], summarize(findings).get(s, 0)))
    print("=" * 50)


def write_reports(findings, target, outdir):
    os.makedirs(outdir, exist_ok=True)
    md_path = os.path.join(outdir, "report.md")
    html_path = os.path.join(outdir, "report.html")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(to_markdown(findings, target))
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(to_html(findings, target))
    print("\n[+] 报告已生成:")
    print("    HTML    : %s" % os.path.abspath(html_path))
    print("    Markdown: %s" % os.path.abspath(md_path))
    return html_path


def wait_ready(url, timeout=30):
    for _ in range(timeout):
        try:
            import urllib.request
            urllib.request.urlopen(url, timeout=2)
            return True
        except Exception:
            time.sleep(1)
    return False


def cmd_lab():
    print(BANNER)
    print("[*] 正在启动自建靶场: http://127.0.0.1:5000")
    print("[*] 按 Ctrl+C 或直接关闭窗口即可停止。\n")
    app = load_lab_app()
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)


def cmd_scan(url, extra):
    args = build_scan_parser().parse_args([url] + extra)
    print(BANNER)
    print("[*] 目标: %s\n" % args.url)
    findings = do_scan(args.url, args)
    if findings is None:
        print("[!] 无法连接目标, 请检查 URL / 目标是否在线。")
        return 1
    print_summary(findings)
    write_reports(findings, args.url, os.path.join(data_dir(), "reports"))
    return 0


def cmd_demo():
    from werkzeug.serving import make_server
    print(BANNER)
    app = load_lab_app()
    srv = make_server("127.0.0.1", 5000, app, threaded=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    if not wait_ready("http://127.0.0.1:5000/", 30):
        print("[!] 靶场启动失败")
        srv.shutdown()
        return 1
    print("[+] 靶场已启动: http://127.0.0.1:5000\n")

    demo_scans = [
        ("被动/敏感文件", ["http://127.0.0.1:5000", "--skip-dirs", "--skip-xss"]),
        ("反射型 XSS", ["http://127.0.0.1:5000/search?q=test", "--skip-dirs"]),
        ("命令注入", ["http://127.0.0.1:5000/ping?host=127.0.0.1", "--skip-dirs", "--skip-xss", "--cmd"]),
        ("SSRF", ["http://127.0.0.1:5000/fetch?url=http://example.com", "--skip-dirs", "--skip-xss", "--ssrf"]),
        ("路径穿越", ["http://127.0.0.1:5000/view?file=notes.txt", "--skip-dirs", "--skip-xss", "--lfi"]),
        ("RFI", ["http://127.0.0.1:5000/include?page=notes.txt", "--skip-dirs", "--skip-xss", "--rfi"]),
        ("文件上传", ["http://127.0.0.1:5000/upload", "--skip-dirs", "--skip-xss", "--upload"]),
        ("自动表单", ["http://127.0.0.1:5000/feedback", "--skip-dirs", "--skip-xss", "--forms"]),
        ("开放重定向", ["http://127.0.0.1:5000/redirect?url=/", "--skip-dirs", "--skip-xss", "--redirect"]),
        ("SSTI", ["http://127.0.0.1:5000/render?template=hello", "--skip-dirs", "--skip-xss", "--ssti"]),
        ("CORS", ["http://127.0.0.1:5000/api/data", "--skip-dirs", "--skip-xss", "--cors"]),
        ("CSRF", ["http://127.0.0.1:5000/transfer", "--skip-dirs", "--skip-xss", "--csrf"]),
        ("XXE", ["http://127.0.0.1:5000/parse?xml=x", "--skip-dirs", "--skip-xss", "--xxe"]),
        ("JSONP", ["http://127.0.0.1:5000/api/data", "--skip-dirs", "--skip-xss", "--jsonp"]),
    ]
    try:
        print("%-14s %s" % ("检测项", "严重/高危/中危/低危/信息"))
        print("-" * 56)
        for i, (name, scan_args) in enumerate(demo_scans, 1):
            args = build_scan_parser().parse_args(scan_args)
            findings = do_scan(args.url, args)
            if findings is None:
                line = "无法连接"
            else:
                s = summarize(findings)
                line = "%s/%s/%s/%s/%s" % (s.get("critical", 0), s.get("high", 0), s.get("medium", 0),
                                           s.get("low", 0), s.get("info", 0))
            print("%-14s %s" % (name, line))
            if findings:
                write_reports(findings, args.url, os.path.join(data_dir(), "reports", "demo_%02d" % i))
        print("\n[+] 完整报告已生成到: %s" % os.path.join(data_dir(), "reports", "demo_*"))
    finally:
        srv.shutdown()
        print("[*] 靶场已停止")
    return 0


# ---------------- GUI ----------------

def run_gui():
    import tkinter as tk
    from tkinter import scrolledtext

    root = tk.Tk()
    root.title("FalconEye 挖洞工具")
    root.geometry("760x560")

    tk.Label(root, text="FalconEye 半自动 Web 漏洞扫描器", font=("微软雅黑", 14, "bold")).pack(pady=(10, 2))
    tk.Label(root, text="仅限已授权目标（刑法第 285 条）", fg="red").pack()

    url_frame = tk.Frame(root)
    url_frame.pack(fill="x", padx=14, pady=8)
    tk.Label(url_frame, text="目标 URL:").pack(side="left")
    url_var = tk.StringVar(value="http://127.0.0.1:5000")
    tk.Entry(url_frame, textvariable=url_var).pack(side="left", fill="x", expand=True, padx=8)

    btn = tk.Frame(root)
    btn.pack(pady=4)
    state = {"proc": None, "kind": None}

    log = scrolledtext.ScrolledText(root, height=18, state="disabled", font=("Consolas", 9))
    log.pack(fill="both", expand=True, padx=14, pady=8)

    def _append(text):
        log.configure(state="normal")
        log.insert("end", text)
        log.see("end")
        log.configure(state="disabled")

    def log_append(text):
        root.after(0, _append, text)

    def launch(args, kind):
        if state["proc"] is not None and state["proc"].poll() is None:
            log_append("[!] 已有任务在运行, 请稍候\n")
            return
        _append("[*] 启动: %s\n" % " ".join(args))
        exe = sys.executable
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.Popen([exe] + args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding="utf-8", errors="replace", bufsize=1,
                                creationflags=creationflags)
        state["proc"] = proc
        state["kind"] = kind

        def reader():
            for line in proc.stdout:
                log_append(line)
            proc.wait()
            log_append("\n[进程已结束]\n")
            state["proc"] = None
            state["kind"] = None
        threading.Thread(target=reader, daemon=True).start()

    def stop_lab():
        p = state["proc"]
        if p is None or p.poll() is not None:
            log_append("[!] 没有正在运行的靶场\n")
            return
        log_append("[*] 正在停止靶场...\n")
        try:
            p.terminate()
            try:
                p.wait(timeout=3)
            except Exception:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)],
                                   capture_output=True)
        except Exception as e:
            log_append("[!] 停止失败: %s\n" % e)

    def open_reports():
        rd = os.path.join(data_dir(), "reports")
        if not os.path.isdir(rd):
            log_append("[!] 还没有报告, 先扫描一次\n")
            return
        try:
            os.startfile(rd)
        except Exception:
            webbrowser.open("file://" + rd)

    def open_lab():
        webbrowser.open("http://127.0.0.1:5000")

    tk.Button(btn, text="① 启动靶场", command=lambda: launch(["--lab"], "lab"), width=14).grid(row=0, column=0, padx=3)
    tk.Button(btn, text="② 停止靶场", command=stop_lab, width=14).grid(row=0, column=1, padx=3)
    tk.Button(btn, text="③ 扫描目标", command=lambda: launch(["--scan", url_var.get().strip(), "--all"], "scan"), width=14).grid(row=0, column=2, padx=3)
    tk.Button(btn, text="④ 一键演示", command=lambda: launch(["--demo"], "demo"), width=14).grid(row=0, column=3, padx=3)
    btn2 = tk.Frame(root)
    btn2.pack(pady=2)
    tk.Button(btn2, text="打开报告", command=open_reports, width=14).grid(row=0, column=0, padx=3)
    tk.Button(btn2, text="浏览器看靶场", command=open_lab, width=14).grid(row=0, column=1, padx=3)

    tk.Label(root, text="提示: 先点 ① 启动靶场, 再点 ③ 扫描；或直接点 ④ 一键演示看完整效果。",
             fg="gray").pack(pady=(0, 8))

    root.mainloop()


def cli_main():
    argv = sys.argv[1:]
    if not argv:
        run_gui()
        return 0
    fix_stdout()
    cmd = argv[0]
    if cmd == "--lab":
        return cmd_lab()
    if cmd == "--scan":
        if len(argv) < 2:
            print("用法: FalconEye.exe --scan <url> [参数...]")
            return 1
        return cmd_scan(argv[1], argv[2:])
    if cmd == "--demo":
        return cmd_demo()
    if cmd in ("--help", "-h", "help"):
        print(BANNER)
        print("用法:")
        print("  双击运行(无参数)        打开图形界面")
        print("  FalconEye.exe --lab     启动自建靶场")
        print("  FalconEye.exe --scan <url> [--all]   扫描目标")
        print("  FalconEye.exe --demo    一键完整演示")
        return 0
    print("未知参数: %s" % cmd)
    print("提示: 无参数双击运行即可打开图形界面。")
    return 1


if __name__ == "__main__":
    sys.exit(cli_main())
