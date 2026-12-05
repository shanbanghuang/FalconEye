# -*- coding: utf-8 -*-
"""统一的漏洞发现(Finding)数据结构与严重等级定义。"""
from dataclasses import dataclass

# 严重等级排序(用于报告排序, 数字越小越靠前)
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SEVERITY_LABEL = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "信息",
}

SEVERITY_COLOR = {
    "critical": "#7f1d1d",
    "high": "#dc2626",
    "medium": "#d97706",
    "low": "#2563eb",
    "info": "#6b7280",
}


@dataclass
class Finding:
    """一条漏洞发现记录。"""
    severity: str          # critical / high / medium / low / info
    title: str             # 简短标题
    detail: str = ""       # 详细描述
    evidence: str = ""     # 证据(URL / 响应片段)
    module: str = ""       # 来源模块
    suggestion: str = ""   # 修复建议

    def sort_key(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 99)
