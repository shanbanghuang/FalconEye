# -*- coding: utf-8 -*-
"""核心数据结构与报告生成测试。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.finding import Finding  # noqa: E402
from modules.fuzz import split_params  # noqa: E402
from modules.report import to_markdown, to_html  # noqa: E402
from modules.httpclient import set_global_headers, merge_headers  # noqa: E402


class TestFinding(unittest.TestCase):
    def test_sort_key_order(self):
        self.assertLess(Finding("critical", "x").sort_key(), Finding("high", "x").sort_key())
        self.assertLess(Finding("high", "x").sort_key(), Finding("low", "x").sort_key())

    def test_unknown_severity(self):
        self.assertEqual(Finding("weird", "x").sort_key(), 99)


class TestSplitParams(unittest.TestCase):
    def test_get_query(self):
        pts = split_params("http://x/search?q=1&id=2")
        self.assertEqual(len(pts), 1)
        method, base, params = pts[0]
        self.assertEqual(method, "GET")
        self.assertEqual(base, "http://x/search")
        self.assertEqual(params, {"q": "1", "id": "2"})

    def test_post_only(self):
        pts = split_params("http://x/login", post_data={"u": "a", "p": "b"})
        self.assertEqual(len(pts), 1)
        self.assertEqual(pts[0][0], "POST")

    def test_no_params(self):
        self.assertEqual(split_params("http://x/"), [])


class TestReport(unittest.TestCase):
    def test_markdown_contains(self):
        f = Finding("high", "XSS", detail="d", evidence="e", module="m", suggestion="s")
        md = to_markdown([f], "http://x")
        self.assertIn("# FalconEye 扫描报告", md)
        self.assertIn("[高危] XSS", md)
        self.assertIn("| 0 | 1 | 0 | 0 | 0 |", md)

    def test_html_escapes(self):
        f = Finding("info", "<script>", detail="<x>")
        h = to_html([f], "http://x")
        self.assertIn("&lt;script&gt;", h)
        self.assertNotIn("<script>", h)


class TestGlobalHeaders(unittest.TestCase):
    def tearDown(self):
        set_global_headers({})

    def test_merge_headers(self):
        set_global_headers({"Cookie": "session=abc"})
        h = merge_headers({"X-Extra": "1"})
        self.assertEqual(h["Cookie"], "session=abc")
        self.assertEqual(h["X-Extra"], "1")
        self.assertIn("User-Agent", h)

    def test_extra_overrides_global(self):
        set_global_headers({"X-Test": "global"})
        h = merge_headers({"X-Test": "extra"})
        self.assertEqual(h["X-Test"], "extra")


if __name__ == "__main__":
    unittest.main()
