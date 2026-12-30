import base64
import io
import json
import unittest
import zipfile
from typing import Any, Dict, Optional

from vulnguard.studio_features import (
    GITHUB_ACTION_YAML,
    HistoryStore,
    build_export_bundle,
    extract_uploaded_files,
    fetch_github_target,
    get_compliance_info,
    get_header_snippets,
    parse_github_url,
    send_webhook_alert,
)
from vulnguard.web import analyze_snippet, apply_patch_and_recheck, scan_file_bundle


class TestStudioFeatures(unittest.TestCase):
    def test_header_snippets_and_compliance_mapping(self):
        snips = get_header_snippets()
        for host in ("nginx", "apache", "caddy", "express", "django", "vercel"):
            self.assertIn(host, snips)
            self.assertTrue(len(snips[host]) > 40)
        comp = get_compliance_info("CWE-89")
        self.assertIn("A03:2021", comp["owasp"])
        self.assertIn("SI-10", comp["nist"])
        self.assertIn("vulnguard.pipeline", GITHUB_ACTION_YAML)

    def test_history_store_trends_and_analytics(self):
        store = HistoryStore(":memory:")
        id1 = store.record(
            kind="code", target="app.py", language="python", verdict="TRUE_POSITIVE",
            cvss=8.6, cwe="CWE-89", headline="SQLi", latency_ms=120.0, payload={"ok": 1},
        )
        store.record(
            kind="url", target="https://example.com", verdict="TRUE_POSITIVE",
            grade="C", score=62, cvss=7.1, headline="Grade C", latency_ms=300.0, payload={"g": "C"},
        )
        store.record(
            kind="url", target="https://example.com", verdict="FALSE_POSITIVE",
            grade="A", score=95, cvss=0.0, headline="Grade A", latency_ms=250.0, payload={"g": "A"},
        )
        self.assertEqual(store.get(id1)["payload"], {"ok": 1})
        self.assertEqual(len(store.list_recent(10)), 3)

        an = store.analytics()
        self.assertEqual(an["total_scans"], 3)
        self.assertEqual(an["verdicts"]["TRUE_POSITIVE"], 2)
        self.assertEqual(an["verdicts"]["FALSE_POSITIVE"], 1)
        self.assertEqual(an["top_cwes"][0][0], "CWE-89")
        self.assertEqual(an["url_trends"][0]["delta"], 33.0)

        store.clear()
        self.assertEqual(store.analytics()["total_scans"], 0)

    def test_export_bundles_all_formats_and_xss_escape(self):
        code_item = {
            "kind": "code",
            "data": {
                "language": "python",
                "verdict": {
                    "verdict": "TRUE_POSITIVE",
                    "cvss_estimate": 8.6,
                    "confidence": 0.92,
                    "cwe": "CWE-89",
                    "auditor_rationale": "Untrusted <script>alert(1)</script> input",
                    "defense_rationale": "No parameterization",
                },
                "summary": {
                    "headline": "SQL Injection Risk",
                    "risk_band": "High",
                    "summary": "Query can be manipulated.",
                    "what_to_do": "Use bound parameters.",
                },
                "patch": {"unified_diff": "-bad\n+good\n"},
            },
        }
        md, ctype, fname = build_export_bundle([code_item], tone="compliance", fmt="markdown")
        self.assertTrue(fname.endswith(".md"))
        self.assertIn("text/markdown", ctype)
        self.assertIn("A03:2021", md)
        self.assertIn("-bad", md)

        share, _, _ = build_export_bundle([code_item], tone="executive", fmt="share")
        self.assertIn("REAL RISK FOUND", share)
        self.assertIn("Use bound parameters.", share)

        raw_json, _, _ = build_export_bundle([code_item], tone="developer", fmt="json")
        self.assertEqual(len(json.loads(raw_json)["items"]), 1)

        html_doc, _, _ = build_export_bundle([code_item], tone="developer", fmt="html")
        self.assertIn("Print / Save as PDF", html_doc)
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)

    def test_export_bundle_handles_multi_zip_and_github_scans_with_escaping(self):
        multi_item = {
            "kind": "multi",
            "data": {
                "source_label": "UPLOAD • demo.zip",
                "scope_label": "Lightweight static patterns + OSV.dev SCA",
                "manifest_files": ["requirements.txt"],
                "sca_findings": [
                    {
                        "package": "pyjwt",
                        "installed_version": "2.8.0",
                        "cve_ids": ["CVE-2026-102268"],
                        "cvss_score": 9.5,
                        "summary": "Key confusion <img src=x onerror=alert(1)>",
                        "recommended_upgrade": "pyjwt>=2.14.0",
                    }
                ],
                "file_results": [
                    {"path": "app/auth.py", "language": "python", "signals_count": 1, "signals": ["dynamic_eval"]},
                    {"path": "app/ok.py", "language": "python", "signals_count": 0, "signals": []},
                ],
            },
        }
        share, _, _ = build_export_bundle([multi_item], tone="executive", fmt="share")
        self.assertIn("UPLOAD • demo.zip", share)
        self.assertIn("Flagged/Review: 1 | Clean: 1", share)
        self.assertIn("[REVIEW] app/auth.py", share)
        self.assertIn("[CLEAN] app/ok.py", share)
        self.assertIn("requirements.txt", share)
        self.assertIn("pyjwt==2.8.0", share)
        self.assertIn("CVE-2026-102268", share)

        md, _, _ = build_export_bundle([multi_item], tone="executive", fmt="markdown")
        self.assertIn("1. Dependency Vulnerabilities (OSV.dev)", md)
        self.assertIn("2. Flagged / Review Needed Code Files", md)
        self.assertIn("3. Clean / No Pattern Found Code Files", md)
        self.assertIn("4. Dependency Manifests Checked (SCA)", md)
        self.assertIn("pyjwt>=2.14.0", md)
        self.assertIn("app/auth.py", md)
        self.assertIn("app/ok.py", md)

        html_doc, _, _ = build_export_bundle([multi_item], tone="executive", fmt="html")
        self.assertIn("Print / Save as PDF", html_doc)
        self.assertIn("Flagged / Review Needed Code Files", html_doc)
        self.assertIn("Clean / No Pattern Found Code Files", html_doc)
        self.assertIn("Dependency Manifests Checked", html_doc)
        self.assertIn("app/ok.py", html_doc)
        self.assertIn("CVE-2026-102268", html_doc)
        self.assertNotIn("<img src=x onerror=alert(1)>", html_doc)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html_doc)

    def test_upload_zip_blocks_zip_slip(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("../escape.py", "print('evil')")
            zf.writestr(".git/config", "bad")
            zf.writestr("app/db.py", "def f(x): return x")
        b64 = base64.b64encode(buf.getvalue()).decode("ascii")
        files = extract_uploaded_files("project.zip", b64)
        names = [n for n, _ in files]
        self.assertEqual(names, ["app/db.py"])

    def test_github_url_parser_and_fetcher(self):
        self.assertEqual(parse_github_url("https://github.com/org/repo")["kind"], "repo")
        blob = parse_github_url("https://github.com/org/repo/blob/main/app/views.py")
        self.assertEqual((blob["kind"], blob["ref"], blob["path"]), ("blob", "main", "app/views.py"))
        with self.assertRaises(ValueError):
            parse_github_url("https://evil.example/org/repo")

        def fake_get(url: str, timeout: float) -> bytes:
            if "api.github.com" in url:
                return json.dumps([
                    {"name": "app.py", "type": "file", "size": 50, "download_url": "https://raw.githubusercontent.com/o/r/main/app.py"}
                ]).encode("utf-8")
            return b"def ok(): return 1\n"

        info, files = fetch_github_target("https://github.com/o/r", http_get=fake_get)
        self.assertEqual(info["owner"], "o")
        self.assertEqual(files[0][0], "app.py")

    def test_github_recursive_tree_skips_unsafe_and_scans_subdirs(self):
        from unittest import mock

        tree_payload = json.dumps({
            "tree": [
                {"path": "requirements.txt", "type": "blob", "size": 50},
                {"path": "app/main.py", "type": "blob", "size": 120},
                {"path": "demo.mp4", "type": "blob", "size": 19_000_000},
                {"path": "node_modules/pkg/index.js", "type": "blob", "size": 100},
                {"path": "../evil.py", "type": "blob", "size": 50},
                {"path": "tests/test_app.py", "type": "blob", "size": 80},
            ]
        }).encode("utf-8")

        class FakeResp:
            def __init__(self, body: bytes) -> None:
                self._body = body

            def read(self, _n: int = -1) -> bytes:
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        def fake_urlopen(req, timeout=12.0):
            u = req.full_url if hasattr(req, "full_url") else str(req)
            if "/git/trees/HEAD" in u:
                return FakeResp(tree_payload)
            return FakeResp(b"def ok(): return 1\n")

        with mock.patch("vulnguard.studio_features.urllib.request.urlopen", side_effect=fake_urlopen):
            _info, files = fetch_github_target("https://github.com/Prince2720/guardrail-agents")
        names = [n for n, _ in files]
        self.assertIn("requirements.txt", names)
        self.assertIn("app/main.py", names)
        self.assertIn("tests/test_app.py", names)
        self.assertNotIn("demo.mp4", names)
        self.assertNotIn("node_modules/pkg/index.js", names)
        self.assertNotIn("../evil.py", names)

    def test_webhook_cvss_gate_and_ssrf_block(self):
        from unittest import mock

        # Disabled by default when VG_WEBHOOK_SECRET is unset.
        with mock.patch.dict("os.environ", {"VG_WEBHOOK_SECRET": ""}, clear=False):
            with self.assertRaises(PermissionError):
                send_webhook_alert("https://example.com/hook", "hi", cvss=9.0)

        with mock.patch.dict("os.environ", {"VG_WEBHOOK_SECRET": "top-secret"}, clear=False):
            with self.assertRaises(PermissionError):
                send_webhook_alert("https://example.com/hook", "hi", cvss=9.0, provided_secret="wrong")

            skipped = send_webhook_alert("https://hooks.slack.com/services/a/b/c", "hi", cvss=4.0, provided_secret="top-secret")
            self.assertFalse(skipped["sent"])

            with self.assertRaises(ValueError):
                send_webhook_alert("http://127.0.0.1/hook", "hi", cvss=9.0, provided_secret="top-secret")

            posted = []
            with mock.patch("vulnguard.studio_features.validate_public_url", return_value="https://example.com/hook"):
                ok = send_webhook_alert(
                    "https://example.com/hook",
                    "alert",
                    cvss=8.5,
                    provided_secret="top-secret",
                    poster=lambda u, h, b, t: (posted.append((u, b)), {"status": 200})[1],
                )
            self.assertTrue(ok["sent"])
            self.assertEqual(len(posted), 1)
            self.assertEqual(posted[0][1]["text"], "alert")

    def test_apply_patch_and_recheck_reduces_risk(self):
        vuln_code = (
            "from flask import request\n"
            "def get_user(cursor):\n"
            "    uid = request.args.get('id')\n"
            "    cursor.execute(f'SELECT * FROM users WHERE id = {uid}')\n"
        )
        before = analyze_snippet({
            "code": vuln_code, "filename": "db.py", "line": 4,
            "cwe": "CWE-89", "use_mock": True, "generate_patch": True,
        })
        self.assertEqual(before["verdict"]["verdict"], "TRUE_POSITIVE")
        after = apply_patch_and_recheck({
            "code": vuln_code, "filename": "db.py", "line": 4,
            "cwe": "CWE-89", "language": "python",
            "unified_diff": before["patch"]["unified_diff"],
            "use_mock": True,
        })
        self.assertEqual(after["verdict"]["verdict"], "FALSE_POSITIVE")
        self.assertLess(after["verdict"]["cvss_estimate"], before["verdict"]["cvss_estimate"])

        bundle = scan_file_bundle([("db.py", vuln_code)], "UPLOAD • db.py")
        self.assertEqual(bundle["file_results"][0]["signals_count"], 1)


if __name__ == "__main__":
    unittest.main()
