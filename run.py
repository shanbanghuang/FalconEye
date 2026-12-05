#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""FalconEye 一键入口 — 环境准备 / 启动靶场 / 扫描 / 完整演示。

用法:
    python run.py setup                  一键安装环境(创建 venv + 装依赖)
    python run.py lab                    启动自建靶场(前台, Ctrl+C 退出)
    python run.py scan <url> [参数...]     对目标做扫描(参数透传给 falconeye.py)
    python run.py demo                   一键跑完整挖洞流程演示

合规: 本工具仅用于测试已获得明确授权的目标(刑法第 285 条)。
"""
import argparse
import os
import re
import subprocess
import sys
import time
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
PY = os.path.join(BASE, "venv", "Scripts", "python.exe") if os.name == "nt" else os.path.join(BASE, "venv", "bin", "python")
FALCONEYE = os.path.join(BASE, "falconeye", "falconeye.py")
LAB = os.path.join(BASE, "lab", "app.py")
REQ = os.path.join(BASE, "falconeye", "requirements.txt")

SEV_RE = re.compile(r"^\s*\[(严重|高危|中危|低危|信息)\]\s+(\d+)", re.M)


def ensure_venv():
    if not os.path.exists(PY):
        print("[*] 创建虚拟环境...")
        subprocess.check_call([sys.executable, "-m", "venv", os.path.join(BASE, "venv")])


def cmd_setup():
    ensure_venv()
    print("[*] 安装依赖 (requests) ...")
    subprocess.check_call([PY, "-m", "pip", "install", "-q", "-r", REQ])
    print("[*] 安装工具链 (flask / sqlmap / dirsearch) ...")
    subprocess.check_call([PY, "-m", "pip", "install", "-q", "flask", "sqlmap", "dirsearch"])
    print("\n[+] 环境准备完成! 现在可以:")
    print("    python run.py lab    # 启动靶场")
    print("    python run.py demo   # 一键跑完整演示")


def cmd_lab():
    ensure_venv()
    print("[*] 启动自建靶场: http://127.0.0.1:5000 (Ctrl+C 退出)")
    subprocess.run([PY, LAB])


def cmd_scan(args):
    ensure_venv()
    cmd = [PY, FALCONEYE, "-u", args.url] + args.falcon_args
    subprocess.run(cmd)


def wait_ready(url, timeout=30):
    for _ in range(timeout):
        try:
            urllib.request.urlopen(url, timeout=2)
            return True
        except Exception:
            time.sleep(1)
    return False


def extract_summary(text):
    return dict(SEV_RE.findall(text or ""))


def cmd_demo():
    ensure_venv()
    print("[*] 启动靶场 ...")
    lab_proc = subprocess.Popen([PY, LAB], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_ready("http://127.0.0.1:5000/"):
            print("[!] 靶场启动失败")
            return
        print("[+] 靶场已启动: http://127.0.0.1:5000\n")

        demo_scans = [
            ("被动/敏感文件", ["-u", "http://127.0.0.1:5000", "--skip-dirs", "--skip-xss"]),
            ("反射型 XSS", ["-u", "http://127.0.0.1:5000/search?q=test", "--skip-dirs"]),
            ("命令注入", ["-u", "http://127.0.0.1:5000/ping?host=127.0.0.1", "--skip-dirs", "--skip-xss", "--cmd"]),
            ("SSRF", ["-u", "http://127.0.0.1:5000/fetch?url=http://example.com", "--skip-dirs", "--skip-xss", "--ssrf"]),
            ("路径穿越", ["-u", "http://127.0.0.1:5000/view?file=notes.txt", "--skip-dirs", "--skip-xss", "--lfi"]),
            ("RFI", ["-u", "http://127.0.0.1:5000/include?page=notes.txt", "--skip-dirs", "--skip-xss", "--rfi"]),
            ("文件上传", ["-u", "http://127.0.0.1:5000/upload", "--skip-dirs", "--skip-xss", "--upload"]),
            ("自动表单", ["-u", "http://127.0.0.1:5000/feedback", "--skip-dirs", "--skip-xss", "--forms"]),
            ("开放重定向", ["-u", "http://127.0.0.1:5000/redirect?url=/", "--skip-dirs", "--skip-xss", "--redirect"]),
            ("SSTI", ["-u", "http://127.0.0.1:5000/render?template=hello", "--skip-dirs", "--skip-xss", "--ssti"]),
            ("CORS", ["-u", "http://127.0.0.1:5000/api/data", "--skip-dirs", "--skip-xss", "--cors"]),
            ("CSRF", ["-u", "http://127.0.0.1:5000/transfer", "--skip-dirs", "--skip-xss", "--csrf"]),
            ("XXE", ["-u", "http://127.0.0.1:5000/parse?xml=x", "--skip-dirs", "--skip-xss", "--xxe"]),
            ("JSONP", ["-u", "http://127.0.0.1:5000/api/data", "--skip-dirs", "--skip-xss", "--jsonp"]),
        ]

        print("%-14s %s" % ("检测项", "严重/高危/中危/低危/信息"))
        print("-" * 56)
        for i, (name, args) in enumerate(demo_scans, 1):
            outdir = os.path.join(BASE, "falconeye", "reports", "demo_%02d" % i)
            r = subprocess.run([PY, FALCONEYE] + args + ["-o", outdir],
                               capture_output=True, text=True, encoding="utf-8", errors="ignore")
            s = extract_summary(r.stdout)
            line = "%s/%s/%s/%s/%s" % (
                s.get("严重", 0), s.get("高危", 0), s.get("中危", 0),
                s.get("低危", 0), s.get("信息", 0),
            )
            print("%-14s %s" % (name, line))

        print("\n[+] 完整报告已生成到: falconeye/reports/demo_* /report.md + report.html")
        print("[*] 提示: 想测 SQL 注入可单独跑: python run.py scan \"http://127.0.0.1:5000/user?id=1\" --sqli")
    finally:
        lab_proc.terminate()
        time.sleep(1)
        print("[*] 靶场已停止")


def main():
    p = argparse.ArgumentParser(description="FalconEye 一键入口")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("setup", help="一键安装环境")
    sub.add_parser("lab", help="启动自建靶场")
    sp = sub.add_parser("scan", help="扫描目标")
    sp.add_argument("url", help="目标 URL")
    sp.add_argument("falcon_args", nargs=argparse.REMAINDER, help="透传给 falconeye.py 的参数")
    sub.add_parser("demo", help="一键跑完整挖洞流程演示")
    args = p.parse_args()

    if args.cmd == "setup":
        cmd_setup()
    elif args.cmd == "lab":
        cmd_lab()
    elif args.cmd == "scan":
        cmd_scan(args)
    elif args.cmd == "demo":
        cmd_demo()
    else:
        p.print_help()


if __name__ == "__main__":
    main()
