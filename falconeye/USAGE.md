# FalconEye 使用文档

> 半自动 Web 漏洞扫描器 · 使用指南（v1.3）

## 1. 环境要求

- Python 3.8+
- 依赖：仅 `requests`（`pip install -r requirements.txt`）
- 可选：`sqlmap`（用于 `--sqli` 深度 SQL 注入检测）

## 2. 安装

```bash
python -m venv venv
venv/Scripts/pip install -r requirements.txt      # Windows
# venv/bin/pip install -r requirements.txt        # Linux / macOS
```

## 3. 快速开始

```bash
# 完整扫描（被动检查 + 目录枚举 + XSS）
python falconeye.py -u http://127.0.0.1:5000

# 一键全量（含命令注入/SSRF/路径穿越/RFI/自动表单/sqlmap）
python falconeye.py -u http://127.0.0.1:5000 --all

# 只做目录枚举 + 被动检查，不测注入
python falconeye.py -u http://127.0.0.1:5000 --skip-xss
```

## 4. 参数详解

| 参数 | 说明 |
|---|---|
| `-u, --url` | 目标 URL（必填） |
| `--data` | POST 请求体，如 `"username=admin&password=x"` |
| `--skip-dirs` | 跳过目录枚举 |
| `--skip-xss` | 跳过反射型 XSS 检测 |
| `--sqli` | sqlmap 深度 SQL 注入（较慢） |
| `--ssrf` | SSRF 检测 |
| `--lfi` | 路径穿越 / 本地文件读取 |
| `--cmd` | 命令注入检测 |
| `--rfi` | RFI（远程文件包含） |
| `--forms` | 自动表单发现 + 测试 |
| `--upload` | 文件上传校验检测 |
| `--subdomain` | 子域名枚举 |
| `--redirect` | 开放重定向检测 |
| `--ssti` | SSTI 模板注入检测 |
| `--cors` | CORS 配置错误检测 |
| `--csrf` | CSRF 防护缺失检测 |
| `--xxe` | XXE 外部实体注入检测 |
| `--jsonp` | JSONP 敏感信息泄露检测 |
| `--all` | 全部检测（除 `--upload`） |
| `-t, --threads` | 目录枚举线程数（默认 20） |
| `--timeout` | 单请求超时秒数（默认 8） |
| `--cookie` | 请求 Cookie，如 `"sessionid=xxx"` |
| `-H, --header` | 自定义请求头，如 `"Authorization: Bearer xxx"`，可多次使用 |
| `-o, --out` | 报告输出目录（默认 `reports`） |

## 5. 各模块用法示例

```bash
# SQL 注入（sqlmap 确认）
python falconeye.py -u "http://target/user?id=1" --sqli

# 命令注入（GET）
python falconeye.py -u "http://target/ping?host=127.0.0.1" --cmd

# 命令注入（POST）
python falconeye.py -u "http://target/ping" --data "host=127.0.0.1" --cmd

# SSRF
python falconeye.py -u "http://target/fetch?url=http://example.com" --ssrf

# 路径穿越 / LFI
python falconeye.py -u "http://target/view?file=notes.txt" --lfi

# RFI（远程文件包含）
python falconeye.py -u "http://target/include?page=notes.txt" --rfi

# 文件上传
python falconeye.py -u "http://target/upload" --upload

# 自动表单发现（解析 <form> 自动测 POST 参数）
python falconeye.py -u "http://target/feedback" --forms

# 子域名枚举
python falconeye.py -u "http://example.com" --subdomain

# 开放重定向
python falconeye.py -u "http://target/redirect?url=/" --redirect

# SSTI 模板注入
python falconeye.py -u "http://target/render?template=hello" --ssti

# CORS 配置错误（对目标根地址带恶意 Origin 探测）
python falconeye.py -u "http://target/api/data" --cors

# CSRF 防护缺失（解析页面 POST 表单）
python falconeye.py -u "http://target/transfer" --csrf

# XXE 外部实体注入
python falconeye.py -u "http://target/parse?xml=x" --xxe

# JSONP 敏感信息泄露
python falconeye.py -u "http://target/api/data" --jsonp
```

> 提示：注入类模块（XSS/SQLi/命令注入/SSRF/LFI/RFI/SSTI/XXE/开放重定向）针对的是**给定 URL 里的参数**。要测某个参数，就把 URL 指向带该参数的端点；`--forms` 能自动发现页面表单并测其参数。`--cors` 与 `--csrf` 面向页面本身（响应头/表单结构），`--jsonp` 未带回调参数时会对根路径追加 `?callback=` 探测一次。

### 登录态扫描

对需要登录的目标，携带会话 Cookie 或自定义请求头，所有检测请求都会带上：

```bash
# 携带会话 Cookie
python falconeye.py -u "http://target/user?id=1" --sqli --cookie "sessionid=abc123"

# 携带任意请求头（可多次）
python falconeye.py -u "http://target/api" --all \
    -H "Authorization: Bearer xxx" -H "X-API-Key: yyy"
```

## 6. 报告

扫描结束后在输出目录生成两份报告：

- `report.md` — Markdown，可直接粘贴 / 投 SRC
- `report.html` — 带样式、按严重等级排序着色，适合存档与展示

## 7. 配合自建靶场

仓库内 `lab/` 是一个刻意内置 20 类漏洞的 Flask 靶场：

```bash
cd lab && ../venv/Scripts/python app.py   # 监听 http://127.0.0.1:5000
```

## 8. 合规声明

本工具**仅用于测试你已获得明确授权的目标**。未经授权对他人系统进行扫描/测试属于违法行为（刑法第 285 条「非法侵入计算机信息系统罪」），请始终遵守目标平台的《漏洞奖励计划》与授权范围。
