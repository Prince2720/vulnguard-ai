from io import BytesIO
from pathlib import Path
from unittest import mock
import contextlib
import io
import os
import tempfile
import threading
import unittest
import urllib.request

from vulnguard import web as web_mod
from vulnguard.web import (
    PlaygroundHandler,
    _default_bind_host_port,
    _get_status,
    _resolve_client_ip,
    analyze_snippet,
    start_keep_alive,
)


class _DummyHandler(PlaygroundHandler):
    def __init__(self, path: str) -> None:
        self.path = path
        self.status = None
        self.sent_headers = []
        self.wfile = BytesIO()

    def send_response(self, code: int, message=None) -> None:
        self.status = code

    def send_header(self, key: str, value: str) -> None:
        self.sent_headers.append((key, value))

    def end_headers(self) -> None:
        pass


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
        self.assertIn("healthCheckPath: /health", bp)
        self.assertIn("startCommand: python -m vulnguard.web", bp)
        self.assertIn("VG_TRUST_PROXY", bp)
        self.assertNotIn("AQ.Ab8", bp)

    def test_health_get_and_head_skip_db_llm_rate_limit_and_logs(self):
        buf = io.StringIO()
        with (
            mock.patch.object(web_mod.HISTORY_STORE, "analytics", side_effect=AssertionError("DB called")),
            mock.patch.object(web_mod, "build_llm_client", side_effect=AssertionError("LLM called")),
            mock.patch.object(web_mod.RATE_LIMITER, "allow", side_effect=AssertionError("Rate limiter called")),
            contextlib.redirect_stdout(buf),
            contextlib.redirect_stderr(buf),
        ):
            h_get = _DummyHandler("/health")
            h_get.do_GET()
            h_get.log_message("GET %s 200", "/health")
            self.assertEqual(h_get.status, 200)
            self.assertEqual(h_get.wfile.getvalue(), b"ok")

            h_head = _DummyHandler("/health")
            h_head.do_HEAD()
            h_head.log_message("HEAD %s 200", "/health")
            self.assertEqual(h_head.status, 200)
            self.assertEqual(h_head.wfile.getvalue(), b"")

        self.assertEqual(buf.getvalue(), "")

    def test_head_healthz_returns_200(self):
        h_ok = _DummyHandler("/healthz")
        h_ok.do_HEAD()
        self.assertEqual(h_ok.status, 200)
        h_404 = _DummyHandler("/nope")
        h_404.do_HEAD()
        self.assertEqual(h_404.status, 404)

    def test_default_bind_host_port_uses_port_env(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PORT", None)
            self.assertEqual(_default_bind_host_port(), ("127.0.0.1", 8080))
        with mock.patch.dict(os.environ, {"PORT": "10000"}, clear=False):
            self.assertEqual(_default_bind_host_port(), ("0.0.0.0", 10000))

    def test_handler_socket_timeout_and_server_daemon_threads_and_no_secret_in_logs(self):
        self.assertGreater(PlaygroundHandler.timeout, 0)
        fake_secret = "SUPER_SECRET_TEST_KEY_12345"
        out = io.StringIO()
        captured_server = {}

        class FakeServer:
            def __init__(self, addr, handler_cls):
                self.addr = addr
                self.handler_cls = handler_cls
                self.daemon_threads = False
                captured_server["srv"] = self

            def serve_forever(self):
                raise KeyboardInterrupt

            def server_close(self):
                pass

        with tempfile.TemporaryDirectory() as td:
            nested_db = str(Path(td) / "sub" / "history.db")
            with (
                mock.patch.dict(os.environ, {"LLM_API_KEY": fake_secret, "RENDER_EXTERNAL_URL": ""}, clear=False),
                mock.patch.object(web_mod, "DB_PATH", nested_db),
                mock.patch.object(web_mod, "ThreadingHTTPServer", FakeServer),
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(out),
            ):
                rc = web_mod.main(["--port", "0"])
            self.assertEqual(rc, 0)
            self.assertTrue(captured_server["srv"].daemon_threads)
            self.assertTrue(Path(nested_db).parent.is_dir())
        self.assertNotIn(fake_secret, out.getvalue())

    def test_start_keep_alive_noop_without_env_and_runs_once_when_set(self):
        with (
            mock.patch.dict(os.environ, {"RENDER_EXTERNAL_URL": ""}, clear=False),
            mock.patch.object(web_mod, "_KEEP_ALIVE_STARTED", False),
        ):
            self.assertFalse(start_keep_alive(interval_sec=0.01))

        pinged = threading.Event()

        def fake_urlopen(req, timeout=10):
            self.assertEqual(req.full_url, "https://example.onrender.com/health")
            pinged.set()
            raise OSError("ignored")

        with (
            mock.patch.dict(os.environ, {"RENDER_EXTERNAL_URL": "https://example.onrender.com/"}, clear=False),
            mock.patch.object(web_mod, "_KEEP_ALIVE_STARTED", False),
            mock.patch.object(urllib.request, "urlopen", side_effect=fake_urlopen),
        ):
            self.assertTrue(start_keep_alive(interval_sec=0.01))
            self.assertFalse(start_keep_alive(interval_sec=0.01))
            self.assertTrue(pinged.wait(timeout=2.0))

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
