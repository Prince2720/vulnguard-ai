import base64
import io
import os
import stat
import unittest
import zipfile
from unittest import mock

from vulnguard.studio_features import (
    COMPLIANCE_DISCLAIMER,
    MAX_ZIP_DEPTH,
    build_export_bundle,
    extract_uploaded_files,
    parse_github_url,
    safe_git_clone,
    send_webhook_alert,
)
from vulnguard.url_audit import _default_fetch, is_public_ip, resolve_and_validate_url, validate_public_url
from vulnguard.web import RateLimiter


class TestSecurityHardening(unittest.TestCase):
    def test_ssrf_ipv4_ipv6_mapped_and_schemes(self):
        blocked = [
            "127.0.0.1", "127.255.255.1", "10.0.0.1", "172.16.0.1", "172.31.255.254",
            "192.168.1.1", "169.254.169.254", "0.0.0.0", "100.64.0.1",
            "::1", "::", "fc00::1", "fd12:3456::1", "fe80::1", "ff02::1",
            "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.5",
        ]
        for addr in blocked:
            self.assertFalse(is_public_ip(addr), f"Expected blocked IP: {addr}")
        self.assertTrue(is_public_ip("93.184.216.34"))
        self.assertTrue(is_public_ip("2606:2800:220:1:248:1893:25c8:1946"))

        for bad_url in (
            "file:///etc/passwd",
            "ftp://example.com/a",
            "gopher://127.0.0.1:6379/_INFO",
            "http://localhost:8080/admin",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://foo.local/secret",
        ):
            with self.assertRaises(ValueError, msg=bad_url):
                validate_public_url(bad_url)

    def test_dns_rebinding_pin_and_redirect_revalidation(self):
        url, host, port, pinned_ip = resolve_and_validate_url(
            "https://example.com/path",
            resolver=lambda _h: ["93.184.216.34"],
        )
        self.assertEqual((host, port, pinned_ip), ("example.com", 443, "93.184.216.34"))
        self.assertEqual(url, "https://example.com/path")

        # Redirect from public host to loopback IP must be blocked on hop 2.
        calls = []

        def fake_resolve(raw_url: str):
            calls.append(raw_url)
            if "public.example" in raw_url:
                return raw_url, "public.example", 443, "93.184.216.34"
            raise ValueError("Refusing to connect to non-public IP address (127.0.0.1)")

        with mock.patch("vulnguard.url_audit.resolve_and_validate_url", side_effect=fake_resolve):
            with mock.patch(
                "vulnguard.url_audit._connect_pinned_http",
                return_value=(302, {"location": "http://127.0.0.1/secret"}, "", None),
            ):
                with self.assertRaises(ValueError):
                    _default_fetch("https://public.example/start", timeout=5.0)
        self.assertEqual(len(calls), 2)

        # Too many redirects capped cleanly.
        with mock.patch(
            "vulnguard.url_audit.resolve_and_validate_url",
            return_value=("https://public.example/loop", "public.example", 443, "93.184.216.34"),
        ):
            with mock.patch(
                "vulnguard.url_audit._connect_pinned_http",
                return_value=(302, {"location": "/loop"}, "", None),
            ):
                with self.assertRaises(ValueError):
                    _default_fetch("https://public.example/loop", timeout=5.0)

    def test_zip_rejects_traversal_symlinks_absolute_and_excess_depth(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("../escape.py", "print(1)")
            zf.writestr("/etc/passwd.py", "root:x:0:0")
            zf.writestr("C:/Windows/win.py", "evil")
            zf.writestr("a/" * (MAX_ZIP_DEPTH + 2) + "deep.py", "x = 1")
            sym = zipfile.ZipInfo("link.py")
            sym.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(sym, "/etc/passwd")
            zf.writestr("src/ok.py", "def ok(): return 1\n")
        b64 = base64.b64encode(buf.getvalue()).decode("ascii")
        files = extract_uploaded_files("archive.zip", b64)
        self.assertEqual([n for n, _ in files], ["src/ok.py"])

    def test_github_blob_traversal_and_safe_git_clone_flags(self):
        with self.assertRaises(ValueError):
            parse_github_url("https://github.com/org/repo/blob/main/../../etc/passwd")
        with self.assertRaises(ValueError):
            parse_github_url("http://github.com/org/repo")
        with mock.patch("vulnguard.studio_features.subprocess.run") as mrun:
            mrun.return_value = mock.Mock(returncode=0, stderr="", stdout="")
            safe_git_clone("https://github.com/org/repo", "/tmp/dest", timeout=15.0)
            cmd = mrun.call_args[0][0]
            self.assertIn("core.hooksPath=/dev/null", cmd)
            self.assertIn("protocol.file.allow=never", cmd)
            self.assertIn("--no-recurse-submodules", cmd)
            self.assertEqual(mrun.call_args[1]["timeout"], 15.0)

    def test_output_escaping_in_html_export_with_xss_and_diff_payloads(self):
        xss_item = {
            "kind": "code",
            "data": {
                "language": "python",
                "verdict": {
                    "verdict": "TRUE_POSITIVE",
                    "cvss_estimate": 8.8,
                    "confidence": 0.9,
                    "confidence_band": "High",
                    "cwe": "CWE-79",
                    "auditor_rationale": '<script>alert("xss")</script> "><img src=x onerror=alert(1)>',
                    "defense_rationale": "<b>bold</b>",
                },
                "summary": {
                    "headline": '<img src=x onerror=alert(2)>',
                    "risk_band": "High",
                    "summary": "Markdown [link](javascript:alert(1)) & <svg onload=alert(3)>",
                    "what_to_do": "Escape output.",
                },
                "patch": {"unified_diff": '-el.innerHTML = x\n+<script>evil()</script>\n'},
            },
        }
        doc, _, _ = build_export_bundle([xss_item], tone="compliance", fmt="html")
        for raw in ('<script>alert("xss")</script>', 'onerror=alert(1)>', '<img src=x', '<svg onload=alert(3)>', '<script>evil()</script>'):
            self.assertNotIn(raw, doc)
        self.assertIn("&lt;script&gt;", doc)
        self.assertIn("&lt;svg onload=alert(3)&gt;", doc)
        self.assertIn("not a compliance certification", doc.lower())

        md_doc, _, _ = build_export_bundle([xss_item], tone="compliance", fmt="markdown")
        self.assertIn(COMPLIANCE_DISCLAIMER, md_doc)

    def test_webhook_requires_secret_and_rate_limiter_enforces_window(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VG_WEBHOOK_SECRET", None)
            with self.assertRaises(PermissionError):
                send_webhook_alert("https://example.com/h", "msg", cvss=9.0)

        rl = RateLimiter(max_requests=2, window_sec=10.0)
        self.assertTrue(rl.allow("127.0.0.1", now=0.0))
        self.assertTrue(rl.allow("127.0.0.1", now=1.0))
        self.assertFalse(rl.allow("127.0.0.1", now=2.0))
        self.assertTrue(rl.allow("127.0.0.2", now=2.0))
        self.assertTrue(rl.allow("127.0.0.1", now=11.0))


if __name__ == "__main__":
    unittest.main()
