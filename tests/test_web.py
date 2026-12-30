import unittest

from vulnguard.web import _get_status, analyze_snippet


class TestWebPlayground(unittest.TestCase):
    def test_status_never_exposes_api_key(self):
        st = _get_status()
        self.assertIn("api_key_configured", st)
        self.assertNotIn("api_key", st)
        self.assertNotIn("LLM_API_KEY", str(st))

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
        self.assertIn("Database Injection Risk", res["plain_english"]["headline"])
        self.assertIn("risk_band", res["plain_english"])


if __name__ == "__main__":
    unittest.main()
