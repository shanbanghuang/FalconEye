# -*- coding: utf-8 -*-
"""注入类模块检测逻辑测试（用 mock 隔离网络）。"""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.httpclient import Response  # noqa: E402
from modules.ssti import check_ssti  # noqa: E402
from modules.cors import check_cors  # noqa: E402
from modules.open_redirect import check_open_redirect  # noqa: E402
from modules.jsonp import check_jsonp  # noqa: E402


class TestSSTI(unittest.TestCase):
    @patch("modules.ssti.random.randint", side_effect=[11, 3])
    @patch("modules.ssti.send_payload",
           return_value=Response(200, {}, "结果是 33", "http://x"))
    def test_detected(self, mock_send, mock_rand):
        findings = check_ssti("http://x/render?template=hi")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")

    @patch("modules.ssti.random.randint", side_effect=[11, 3, 12, 4, 13, 5, 14, 6])
    @patch("modules.ssti.send_payload",
           return_value=Response(200, {}, "原样回显", "http://x"))
    def test_reflected_not_detected(self, mock_send, mock_rand):
        self.assertEqual(check_ssti("http://x/render?template=hi"), [])


class TestCORS(unittest.TestCase):
    def _resp(self, acao=None, cred="false"):
        headers = {}
        if acao:
            headers["Access-Control-Allow-Origin"] = acao
            headers["Access-Control-Allow-Credentials"] = cred
        return SimpleNamespace(headers=headers)

    @patch("modules.cors.requests.get")
    def test_reflect_origin_with_cred(self, mock_get):
        mock_get.return_value = self._resp("https://evil-falconeye.example.com", "true")
        findings = check_cors("http://x")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")

    @patch("modules.cors.requests.get")
    def test_no_acao(self, mock_get):
        mock_get.return_value = self._resp()
        self.assertEqual(check_cors("http://x"), [])

    @patch("modules.cors.requests.get")
    def test_strict_origin_not_flagged(self, mock_get):
        mock_get.return_value = self._resp("https://good-site.com", "false")
        self.assertEqual(check_cors("http://x"), [])


class TestOpenRedirect(unittest.TestCase):
    def _resp(self, code, loc):
        return SimpleNamespace(status_code=code, headers={"Location": loc},
                               url="http://x/redirect")

    @patch("modules.open_redirect.requests.get")
    def test_detected(self, mock_get):
        mock_get.return_value = self._resp(302, "https://evil-falconeye.example.com/FalconEye")
        findings = check_open_redirect("http://x/redirect?url=/")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")

    @patch("modules.open_redirect.requests.get")
    def test_no_redirect(self, mock_get):
        mock_get.return_value = self._resp(200, "")
        self.assertEqual(check_open_redirect("http://x/redirect?url=/"), [])

    @patch("modules.open_redirect.requests.get")
    def test_internal_redirect_not_flagged(self, mock_get):
        mock_get.return_value = self._resp(302, "/dashboard")
        self.assertEqual(check_open_redirect("http://x/redirect?url=/"), [])


def _jsonp_side_effect(base, method, params, timeout=None):
    cb = params.get("callback", "")
    return Response(200, {}, '%s({"username":"admin","password":"x"})' % cb, base)


def _reflected_side_effect(base, method, params, timeout=None):
    cb = params.get("callback", "")
    return Response(200, {}, '<html><p>callback=%s({"a":1})</p></html>' % cb, base)


class TestJSONP(unittest.TestCase):
    @patch("modules.jsonp.send_payload", side_effect=_jsonp_side_effect)
    def test_detected(self, mock_send):
        findings = check_jsonp("http://x/api/data?callback=cb")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")

    @patch("modules.jsonp.send_payload",
           return_value=Response(200, {}, '{"a":1}', "http://x"))
    def test_plain_json_not_flagged(self, mock_send):
        self.assertEqual(check_jsonp("http://x/api/data?callback=cb"), [])

    @patch("modules.jsonp.send_payload", side_effect=_reflected_side_effect)
    def test_callback_reflected_mid_html_not_flagged(self, mock_send):
        self.assertEqual(check_jsonp("http://x/page?callback=cb"), [])


if __name__ == "__main__":
    unittest.main()
