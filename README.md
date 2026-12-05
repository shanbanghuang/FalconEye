# FalconEye · 半自动 Web 漏洞扫描器（网络安全实战项目 + 自建靶场）

[![Tests](https://github.com/shanbanghuang/FalconEye/actions/workflows/tests.yml/badge.svg)](https://github.com/shanbanghuang/FalconEye/actions/workflows/tests.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-2563eb.svg)](https://www.python.org/)
[![License MIT](https://img.shields.io/badge/License-MIT-16a34a.svg)](LICENSE)

一个**可直接上手的半自动 Web 漏洞扫描器（Web Vulnerability Scanner）** + 自建靶场，纯 Python 编写，覆盖 **19 类**常见 Web 漏洞检测 —— XSS、SQL 注入（SQL Injection）、命令注入（Command Injection）、SSRF、SSTI 模板注入、XXE 外部实体、CORS 配置错误、CSRF、JSONP 泄露、开放重定向、文件上传、路径穿越 / LFI 等，支持 Markdown / HTML 双格式报告与登录态扫描，面向授权范围内的安全测试、CTF 练习与 SRC 漏洞报告辅助。

## 桌面版 exe（双击即用，无需装环境）

给完全不懂技术的人用：打包成 `FalconEye.exe` 双击即用，**不需要装 Python、不需要装任何依赖**。

- 双击 `FalconEye.exe` → 弹出图形界面（① 启动靶场 ② 停止靶场 ③ 扫描目标 ④ 一键演示）。
- 首次使用直接点「④ 一键演示」，自动跑完"启动靶场 → 扫 8 类漏洞 → 出报告"。
- 报告生成在 exe 同目录的 `reports/` 下。
- 打包方式：`python -m PyInstaller --onefile --windowed --name FalconEye --paths falconeye --add-data "falconeye/wordlists/common.txt;falconeye/wordlists" --add-data "falconeye/wordlists/subdomains.txt;falconeye/wordlists" --add-data "lab/app.py;lab" --add-data "lab/files/notes.txt;lab/files" --add-data "lab/files/secret.txt;lab/files" --collect-all flask --collect-all werkzeug --collect-all jinja2 --collect-all requests --collect-all urllib3 launcher.py`
- 说明：exe 版不含 sqlmap（外部工具），SQL 深度检测会跳过，其余 18 类检测照常。

## 一键使用

> **第一次用？** 不会装环境、不知道在哪敲命令的，先看这份零基础教程（从下载 Python 到跑起来，一步步都写好了）：
> 👉 **[INSTALL.md](INSTALL.md)**

```bash
# 1. 装环境（首次，自动创建 venv 并安装依赖）
python run.py setup

# 2. 启动自建靶场
python run.py lab            # 监听 http://127.0.0.1:5000

# 3. 扫任意目标
python run.py scan http://example.com --all

# 4. 一键跑完整挖洞流程演示（启动靶场 → 全模块扫描 → 出报告）
python run.py demo
```

> 环境要求：Python 3.8+，无其他系统依赖（不需要 Docker / 管理员权限）。

## 挖洞流程

```
目标 URL 输入
   │
   ▼
被动检查(安全头/敏感文件/目录浏览/指纹) + 目录枚举
   │
   ▼
注入检测: XSS / SQL注入 / 命令注入 / SSRF / 路径穿越 / RFI / 文件上传 / 自动表单
   │
   ▼
子域名枚举(可选)
   │
   ▼
生成报告(Markdown + HTML, 按严重等级排序)
```

## 覆盖的检测能力（19 类）

XSS · SQL 注入(sqlmap) · 命令注入 · SSRF · 路径穿越/LFI · RFI · 文件上传 · 自动表单 · 子域名枚举 · 敏感文件 · 安全响应头 · 目录浏览 · 技术指纹 · 开放重定向 · SSTI · CORS · CSRF · XXE · JSONP

## 架构

```mermaid
flowchart TB
    subgraph 入口
        CLI["CLI 入口 falconeye.py / launcher.py"]
    end
    subgraph 被动层
        P["passive.py<br>安全头 / 敏感文件 / 目录浏览 / 指纹"]
        R["recon.py<br>目录枚举 / 子域名"]
    end
    subgraph 注入检测层
        I1["XSS / SQLi / 命令注入"]
        I2["SSRF / 路径穿越 / RFI"]
        I3["SSTI / XXE"]
        I4["开放重定向 / CORS / CSRF / JSONP"]
    end
    subgraph 输出层
        F["Finding 统一数据结构"]
        REP["report.py<br>Markdown + HTML"]
    end
    CLI --> P & R & I1 & I2 & I3 & I4
    P --> F
    R --> F
    I1 --> F
    I2 --> F
    I3 --> F
    I4 --> F
    F --> REP
```

## 登录态 / 自定义请求头扫描

对需要登录的目标，通过 `--cookie` 或 `-H` 携带会话/授权信息，所有检测请求都会带上：

```bash
# 携带会话 Cookie
python run.py scan "http://target/user?id=1" --sqli --cookie "sessionid=abc123"

# 携带任意请求头（可多次）
python falconeye/falconeye.py -u "http://target/api" --all \
    -H "Authorization: Bearer xxx" -H "X-API-Key: yyy"
```

## 单元测试

```bash
cd falconeye
python -m unittest discover -s tests -v
```

## 项目结构

```
security-lab/
├── run.py                # 一键入口(setup/lab/scan/demo)
├── README.md             # 本文件
├── LICENSE               # MIT
├── venv/                 # 虚拟环境(自动创建, 不入库)
├── falconeye/            # 扫描器
│   ├── falconeye.py      #   CLI 入口
│   ├── README.md         #   项目说明
│   ├── USAGE.md          #   使用文档
│   ├── docs/showcase.html #  作品展示页
│   ├── wordlists/        #   内置字典
│   └── modules/          #   检测模块
├── lab/                  # 自建靶场(20 个漏洞点, 端口 5000)
└── lab_fixed/            # 修复版靶场(演示"扫→改→复验"闭环, 端口 5001)
```

## 详细文档

- 扫描器说明：[falconeye/README.md](falconeye/README.md)
- 使用文档：[falconeye/USAGE.md](falconeye/USAGE.md)
- 作品展示页：[falconeye/docs/showcase.html](falconeye/docs/showcase.html)

## 合规声明

本工具**仅用于测试你已获得明确授权的目标**。未经授权对他人系统进行扫描/测试属于违法行为（刑法第 285 条「非法侵入计算机信息系统罪」），请始终遵守目标平台的《漏洞奖励计划》与授权范围。
