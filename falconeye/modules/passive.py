# -*- coding: utf-8 -*-
"""被动检查模块: 安全响应头、服务端信息泄露、敏感文件、目录浏览。

这些都是"只读"的轻量检查, 不产生破坏性请求, 速度快、误报低。
"""
from .httpclient import http_get
from .finding import Finding

# 缺失即提示的安全响应头: header -> (等级, 描述)
SECURITY_HEADERS = {
    "Strict-Transport-Security": ("low", "缺少 HSTS 头, 无法强制 HTTPS, 可能被降级攻击"),
    "Content-Security-Policy": ("low", "缺少 CSP 头, 降低了对 XSS 的缓解能力"),
    "X-Frame-Options": ("low", "缺少 X-Frame-Options / frame-ancestors, 页面可能被点击劫持"),
    "X-Content-Type-Options": ("low", "缺少 X-Content-Type-Options, 存在 MIME 嗅探风险"),
    "Referrer-Policy": ("info", "缺少 Referrer-Policy, 跨域请求时可能泄露来源 URL"),
    "Permissions-Policy": ("info", "缺少 Permissions-Policy, 未限制浏览器特性权限"),
}

# 敏感文件/路径: (path, 内容特征串, 等级, 描述)
# 内容特征串为 None 表示"只要返回 200 即视为命中"
SENSITIVE_FILES = [
    ("/.git/config", "[core]", "high", "Git 仓库配置泄露, 可进一步拖取源码"),
    ("/.env", "=", "high", ".env 环境变量文件泄露(可能含数据库口令/密钥)"),
    ("/phpinfo.php", "phpinfo", "medium", "PHP 配置信息泄露"),
    ("/web.config", "<configuration", "medium", "IIS/ASP.NET 配置文件泄露"),
    ("/.htaccess", "Rewrite", "medium", "Apache 配置文件泄露"),
    ("/actuator/env", "propertySources", "high", "Spring Boot Actuator 未授权, 泄露配置"),
    ("/actuator", "_links", "medium", "Spring Boot Actuator 端点暴露"),
    ("/swagger-ui.html", "swagger", "medium", "Swagger API 文档暴露"),
    ("/v2/api-docs", "swagger", "medium", "Swagger API 文档暴露"),
    ("/druid/index.html", "Druid", "medium", "Druid 监控页面暴露"),
    ("/robots.txt", "Disallow", "info", "robots.txt 可能暴露隐藏路径"),
    ("/sitemap.xml", "<urlset", "info", "站点地图暴露目录结构"),
    ("/backup.zip", None, "medium", "备份文件疑似可下载"),
    ("/backup.tar.gz", None, "medium", "备份文件疑似可下载"),
]


def check_security_headers(base, resp):
    """检查安全响应头是否缺失。"""
    findings = []
    present = {k.lower() for k in resp.headers}
    for header, (sev, msg) in SECURITY_HEADERS.items():
        if header.lower() not in present:
            findings.append(Finding(
                sev, msg,
                detail="响应头中缺少 %s" % header,
                evidence=base, module="passive.headers",
                suggestion="在 Web 服务器或应用层配置 %s 响应头" % header,
            ))
    return findings


def check_banner(base, resp):
    """检查服务端版本信息是否泄露。"""
    findings = []
    interesting = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator", "X-Backend-Server"]
    for h in interesting:
        if h in resp.headers:
            findings.append(Finding(
                "info", "服务端版本信息泄露: %s" % h,
                detail="%s: %s" % (h, resp.headers[h]),
                evidence=base, module="passive.banner",
                suggestion="隐藏或改写服务器版本头, 减少攻击面信息暴露",
            ))
    return findings


def check_sensitive_files(base, timeout=8):
    """探测常见敏感文件/路径是否可访问。"""
    findings = []
    root = base.rstrip("/")
    for path, sig, sev, msg in SENSITIVE_FILES:
        url = root + path
        resp = http_get(url, timeout=timeout)
        if resp.status != 200:
            continue
        if sig is None or sig.lower() in (resp.text or "").lower():
            findings.append(Finding(
                sev, msg,
                detail="可访问: %s (HTTP %s, %d 字节)" % (path, resp.status, len(resp.text)),
                evidence=url, module="passive.sensitive",
                suggestion="删除或禁止访问该文件/路径, 并排查是否已泄露敏感信息",
            ))
    return findings


def check_directory_listing(base, resp):
    """检测是否开启了目录浏览。"""
    findings = []
    t = resp.text or ""
    markers = ("<title>Index of", "Index of /", "Directory Listing", "[To Parent Directory]")
    if any(m in t for m in markers):
        findings.append(Finding(
            "medium", "目录浏览已开启",
            detail="响应中检测到目录列表特征",
            evidence=base, module="passive.listing",
            suggestion="关闭 Web 服务器的目录浏览(autoindex / Options -Indexes)",
        ))
    return findings
