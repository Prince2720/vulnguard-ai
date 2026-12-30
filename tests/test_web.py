from pathlib import Path
import unittest

from vulnguard.web import _get_status, _resolve_client_ip, analyze_snippet


class TestWebPlayground(unittest.TestCase):
    def test_status_never_exposes_api_key(self):
        st = _get_status()
        self.assertIn("api_key_configured", st)
        self.assertNotIn("api_key", st)
        self.assertNotIn("LLM_API_KEY", str(st))

    def test_proxy_ip_resolution_and_render_blueprint(self):
        self.assertEqual(_resolve_client_ip("10.0.0.1", "203.0.113.5, 10.0.0.1", trust_proxy=False), "10.0.0.1")
        self.assertEqual(_resolve_client_ip("10.0.0.1", "203.0.113.5, 10.0.0.1", trust_proxy=True), "203.0.113.5")
        bp = Path("render.yaml").read_text(encoding="utf-8")
        self.assertIn("healthCheckPath: /healthz", bp)
        self.assertIn("--host 0.0.0.0 --port $PORT", bp)
        self.assertIn("VG_TRUST_PROXY", bp)
        self.assertNotIn("AQ.Ab8", bp)

    def test_head_healthz_returns_200(self):
        from vulnguard.web import PlaygroundHandler

        class DummyHandler(PlaygroundHandler):
            def __init__(self, path: str) -> None:
                self.path = path
                self.status = None
                self.sent_headers = []

            def send_response(self, code: int, message=None) -> None:
                self.status = code

            def send_header(self, key: str, value: str) -> None:
                self.sent_headers.append((key, value))

            def end_headers(self) -> None:
                pass

        h_ok = DummyHandler("/healthz")
        h_ok.do_HEAD()
        self.assertEqual(h_ok.status, 200)
        h_404 = DummyHandler("/nope")
        h_404.do_HEAD()
        self.assertEqual(h_404.status, 404)

    def test_analyze_snippet_sqli_mock(self):
        code = (
            "from flask import request\n"
            "def f(cursor):\n"
            "    uid = request.args.get('id')\n"
            "    cursor.execute(f'SELECT * FROM u WHERE id={uid}')\n"
        )
        res = analyze_snippet({
            "code": code,
            "filename": "../evil.py",
            "line": 4,
            "cwe": "CWE-89",
            "severity": "ERROR",
            "use_mock": True,
            "generate_patch": True,
        })
        self.assertEqual(res["verdict"]["verdict"], "TRUE_POSITIVE")
        self.assertTrue(res["patch"]["git_apply_ok"])
        self.assertTrue(res["patch"]["syntax_valid"])
        self.assertEqual(res["slice"]["path"], "evil.py")
        self.assertIn("SQL Injection Risk", res["plain_english"]["headline"])
        self.assertIn("risk_band", res["plain_english"])


if __name__ == "__main__":
    unittest.main()
