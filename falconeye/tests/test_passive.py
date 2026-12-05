# -*- coding: utf-8 -*-
"""被动检查与 CSRF 检测测试。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.httpclient import Response  # noqa: E402
from modules.passive import (check_security_headers, check_banner,  # noqa: E402
                             check_directory_listing)
from modules.csrf import check_csrf  # noqa: E402


class TestSecurityHeaders(unittest.TestCase):
    def test_missing_headers(self):
        resp = Response(200, {}, "", "http://x")
        findings = check_security_headers("http://x", resp)
        self.assertGreaterEqual(len(findings), 4)

    def test_present_headers_not_flagged(self):
        resp = Response(200, {
            "Strict-Transport-Security": "max-age=1",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
        }, "", "http://x")
        findings = check_security_headers("http://x", resp)
        self.assertFalse(any("HSTS" in f.title for f in findings))


class TestBanner(unittest.TestCase):
    def test_server_banner(self):
        resp = Response(200, {"Server": "nginx/1.2.3"}, "", "http://x")
        findings = check_banner("http://x", resp)
        self.assertTrue(any("Server" in f.title for f in findings))


class TestDirectoryListing(unittest.TestCase):
    def test_listing_detected(self):
        resp = Response(200, {}, "<title>Index of /files/</title>", "http://x/files/")
        self.assertEqual(len(check_directory_listing("http://x/files/", resp)), 1)

    def test_normal_page_not_flagged(self):
        resp = Response(200, {}, "<h1>hello</h1>", "http://x/")
        self.assertEqual(check_directory_listing("http://x/", resp), [])


class TestCSRF(unittest.TestCase):
    def test_post_form_without_token(self):
        html = '<form method="POST"><input name="amount"></form>'
        findings = check_csrf("http://x", html=html)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")

    def test_post_form_with_token(self):
        html = ('<form method="POST">'
                '<input type="hidden" name="csrf_token" value="x">'
                '<input name="amount"></form>')
        self.assertEqual(check_csrf("http://x", html=html), [])

    def test_get_form_ignored(self):
        html = '<form method="GET"><input name="q"></form>'
        self.assertEqual(check_csrf("http://x", html=html), [])


if __name__ == "__main__":
    unittest.main()
