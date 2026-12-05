# FalconEye — 半自动 Web 漏洞扫描器

> 一个纯 Python、模块化的半自动 Web 漏洞扫描器，面向**授权范围内的安全测试**、CTF、靶场练习与 SRC 报告辅助。

## 能力概览

| 模块                    | 功能                            | 是否默认开启              |
| --------------------- | ----------------------------- | ------------------- |
| `passive`             | 安全响应头检查、服务端版本泄露、敏感文件探测、目录浏览检测 | ✅                   |
| `recon`               | 技术栈指纹识别 + 多线程目录/路径枚举(自实现)     | ✅                   |
| `recon.subdomain`     | 子域名枚举(DNS 解析)                 | ❌ (需 `--subdomain`) |
| `injection.xss`       | 反射型 XSS 检测(支持 GET/POST)       | ✅                   |
| `injection.sqli`      | 调用 sqlmap 做深度 SQL 注入检测        | ❌ (需 `--sqli`)      |
| `injection.ssrf`      | SSRF 检测(本地回调服务器)              | ❌ (需 `--ssrf`)      |
| `injection.traversal` | 路径穿越 / 任意文件读取检测               | ❌ (需 `--lfi`)       |
| `injection.cmd`       | 命令注入检测(标记回显)                  | ❌ (需 `--cmd`)       |
| `inclusion.rfi`       | RFI(远程文件包含)检测                 | ❌ (需 `--rfi`)       |
| `upload`              | 文件上传校验检测                      | ❌ (需 `--upload`)    |
| `forms`               | 自动表单发现 + 参数测试                 | ❌ (需 `--forms`)     |
| `open_redirect`       | 开放重定向检测                      | ❌ (需 `--redirect`)  |
| `injection.ssti`      | SSTI 模板注入检测                    | ❌ (需 `--ssti`)      |
| `cors`                | CORS 配置错误检测                    | ❌ (需 `--cors`)      |
| `csrf`                | CSRF 防护缺失检测                    | ❌ (需 `--csrf`)      |
| `injection.xxe`       | XXE 外部实体注入检测                  | ❌ (需 `--xxe`)       |
| `jsonp`               | JSONP 敏感信息泄露检测                | ❌ (需 `--jsonp`)     |
| `report`              | 生成 Markdown + HTML 双格式报告      | ✅                   |

## 目录结构

```
falconeye/
├── falconeye.py            # 入口(CLI)
├── requirements.txt        # 依赖(仅 requests)
├── wordlists/
│   ├── common.txt          # 目录枚举字典
│   └── subdomains.txt      # 子域名字典
└── modules/
    ├── finding.py          # 漏洞发现数据结构与等级定义
    ├── httpclient.py       # 轻量 HTTP 客户端
    ├── fuzz.py             # 注入点提取(GET/POST)
    ├── passive.py          # 被动检查
    ├── recon.py            # 指纹 + 目录枚举
    ├── subdomain.py        # 子域名枚举
    ├── injection.py        # XSS / SQLi
    ├── ssrf.py             # SSRF
    ├── path_traversal.py   # 路径穿越
    ├── command_injection.py # 命令注入
    ├── file_inclusion.py   # RFI 文件包含
    ├── file_upload.py      # 文件上传
    ├── forms.py            # 自动表单发现
    ├── open_redirect.py    # 开放重定向
    ├── ssti.py             # SSTI 模板注入
    ├── cors.py             # CORS 配置错误
    ├── csrf.py             # CSRF 防护缺失
    ├── xxe.py              # XXE 外部实体注入
    ├── jsonp.py            # JSONP 敏感信息泄露
    └── report.py           # 报告生成
```

## 快速开始

```bash
# 1. 安装依赖(建议在虚拟环境中)
python -m venv venv
venv/Scripts/pip install -r requirements.txt   # Windows
# venv/bin/pip install -r requirements.txt     # Linux / macOS

# 2. 运行
python falconeye.py -u http://127.0.0.1:3000
python falconeye.py -u http://127.0.0.1:3000 --sqli -o reports
```

## 命令行参数

```
-u, --url        目标 URL(必填)
--data           指定 POST 请求体参数, 如 "username=admin&password=x"
--skip-dirs      跳过目录枚举
--skip-xss       跳过反射型 XSS 检测
--sqli           启用 sqlmap 深度 SQL 注入检测(较慢)
--ssrf           启用 SSRF 检测
--lfi            启用路径穿越/任意文件读取检测
--cmd            启用命令注入检测
--rfi            启用 RFI(远程文件包含)检测
--forms          自动发现页面表单并测试其参数
--upload         对给定 URL 做文件上传校验检测
--subdomain      对目标域名做子域名枚举
--redirect       启用开放重定向检测
--ssti           启用 SSTI 模板注入检测
--cors           启用 CORS 配置错误检测
--csrf           启用 CSRF 防护缺失检测
--xxe            启用 XXE 外部实体注入检测
--jsonp          启用 JSONP 敏感信息泄露检测
--all            启用全部检测(除 --upload 需指定上传端点)
-t, --threads    目录枚举线程数(默认 20)
--timeout        单请求超时秒数(默认 8)
--cookie         请求 Cookie, 如 "sessionid=xxx"
-H, --header     自定义请求头, 如 "Authorization: Bearer xxx", 可多次使用
-o, --out        报告输出目录(默认 reports)
```

## 报告

运行后在输出目录生成两份报告：

- `report.md` — Markdown 版，可直接粘贴或投 SRC
- `report.html` — 带样式的 HTML 版，按严重等级排序着色

## 单元测试

```bash
cd falconeye
python -m unittest discover -s tests -v
```

覆盖 finding / fuzz / report / passive / csrf / ssti / cors / open_redirect / jsonp 等核心逻辑，用 mock 隔离网络，无需启动靶场即可运行。

## 后续可扩展方向

- [x] POST 参数支持(`--data`)
- [x] 命令注入、SSRF、路径穿越检测
- [x] 子域名枚举
- [x] 文件包含(LFI 路径穿越 + RFI)、文件上传检测
- [x] 自动表单发现(解析 <form> 自动测 POST 参数)
- [x] 开放重定向、SSTI、CORS、CSRF、XXE、JSONP (v1.3)
- [x] 更细的误报抑制(被动检查改为基于 scheme+host 根地址)
- [ ] 端口扫描集成、nuclei 模板引擎式插件化
- [ ] HTTP 请求走私、JWT 弱密钥/alg=none、反序列化检测
- [ ] 登录态/Cookie 会话处理(支持带凭证扫描)
- [ ] 多目标批量扫描 + 结果入库

## 合规声明

本工具仅用于测试你已获得明确授权的目标。**未经授权对他人系统进行扫描/测试属于违法行为(刑法第 285 条「非法侵入计算机信息系统罪」)。** 请始终遵守目标平台的《漏洞奖励计划》与授权范围。
