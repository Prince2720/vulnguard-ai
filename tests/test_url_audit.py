import unittest

from vulnguard.url_audit import audit_url, evaluate_response, is_public_ip, validate_public_url
from vulnguard.web import analyze_snippet, detect_language


class TestUrlAuditAndMultiLang(unittest.TestCase):
    def test_ssrf_blocks_private_loopback_and_metadata_ips(self):
        self.assertFalse(is_public_ip("127.0.0.1"))
        self.assertFalse(is_public_ip("10.0.0.5"))
        self.assertFalse(is_public_ip("172.16.1.2"))
        self.assertFalse(is_public_ip("192.168.1.1"))
        self.assertFalse(is_public_ip("169.254.169.254"))
        self.assertFalse(is_public_ip("::1"))
        self.assertTrue(is_public_ip("93.184.216.34"))

        with self.assertRaises(ValueError):
            validate_public_url("http://127.0.0.1:8080")
        with self.assertRaises(ValueError):
            validate_public_url("http://localhost/admin")
        with self.assertRaises(ValueError):
            validate_public_url("file:///etc/passwd")
        with self.assertRaises(ValueError):
            validate_public_url("https://internal.example", resolver=lambda _h: ["10.0.0.1"])

        normalized = validate_public_url("example.com", resolver=lambda _h: ["93.184.216.34"])
        self.assertEqual(normalized, "https://example.com")

    def test_url_audit_scoring_strong_vs_weak_headers(self):
        strong = evaluate_response(
            "https://secure.example",
            "https://secure.example",
            200,
            {
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY",
                "referrer-policy": "strict-origin-when-cross-origin",
                "set-cookie": "sid=abc; Secure; HttpOnly; SameSite=Lax",
            },
            "<html><body>ok</body></html>",
            {"verified": True, "protocol": "TLSv1.3", "days_remaining": 60},
        )
        self.assertEqual(strong.grade, "A")
        self.assertEqual(strong.score, 100)
        self.assertEqual(strong.verdict, "FALSE_POSITIVE")

        weak = audit_url(
            "http://weak.example",
            resolver=lambda _h: ["93.184.216.34"],
            fetcher=lambda u, t: (
                u, 200,
                {
                    "server": "nginx/1.18.0",
                    "access-control-allow-origin": "*",
                    "set-cookie": "session=xyz",
                },
                "<html></html>",
                None,
            ),
        )
        self.assertIn(weak.grade, {"D", "F"})
        self.assertEqual(weak.verdict, "TRUE_POSITIVE")
        ids = {c.id for c in weak.checks if c.status != "pass"}
        self.assertIn("tls", ids)
        self.assertIn("csp", ids)
        self.assertIn("cors", ids)
        self.assertIn("cookies", ids)
        self.assertIn("disclosure", ids)

    def test_multi_language_detection_and_sql_js_analysis(self):
        sql = "SELECT * FROM users WHERE name = '" + "' + user_input;"
        self.assertEqual(detect_language(sql), "sql")
        r_sql = analyze_snippet({"code": sql, "language": "auto", "use_mock": True, "generate_patch": False})
        self.assertEqual(r_sql["language"], "sql")
        self.assertEqual(r_sql["verdict"]["verdict"], "TRUE_POSITIVE")

        js = 'function f(u) { document.getElementById("x").innerHTML = u; }'
        self.assertEqual(detect_language(js), "javascript")
        r_js = analyze_snippet({"code": js, "language": "auto", "cwe": "CWE-79", "use_mock": True, "generate_patch": False})
        self.assertEqual(r_js["language"], "javascript")
        self.assertEqual(r_js["verdict"]["verdict"], "TRUE_POSITIVE")


if __name__ == "__main__":
    unittest.main()
