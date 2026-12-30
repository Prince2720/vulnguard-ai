import unittest

from vulnguard.web import HTML_PAGE, analyze_snippet, classify_ui_state


class TestUiStatesAndHonesty(unittest.TestCase):
    def test_four_distinct_ui_states(self):
        self.assertEqual(
            classify_ui_state({"verdict": "TRUE_POSITIVE"}, {"taint": {"sinks": ["cursor.execute"]}}),
            "REAL_VULNERABILITY",
        )
        self.assertEqual(
            classify_ui_state({"verdict": "FALSE_POSITIVE"}, {"taint": {"sinks": ["cursor.execute"], "mitigations": ["params"]}}),
            "FALSE_ALARM_PROTECTED",
        )
        self.assertEqual(
            classify_ui_state({"verdict": "FALSE_POSITIVE"}, {"taint": {"sinks": [], "unparameterized_sink": False, "mitigations": []}}),
            "NO_VULNERABLE_PATTERN",
        )
        self.assertEqual(
            classify_ui_state({"verdict": "NEEDS_REVIEW"}, {"taint": {"sinks": ["eval"]}}),
            "NEEDS_HUMAN_REVIEW",
        )

    def test_no_finding_hides_owasp_cvss_and_location(self):
        benign = "def add(a, b):\n    return a + b\n"
        res = analyze_snippet({"code": benign, "filename": "math_util.py", "line": 1, "cwe": "CWE-89", "use_mock": True, "generate_patch": False})
        self.assertEqual(res["ui_state"], "NO_VULNERABLE_PATTERN")
        self.assertFalse(res["has_finding"])
        self.assertIsNone(res["finding_location"])
        self.assertEqual(res["verdict"]["cvss_estimate"], 0.0)
        self.assertEqual(res["compliance"]["owasp"], "")
        self.assertEqual(res["summary"]["headline"], "No vulnerable pattern found")
        self.assertNotIn("Already Protected", res["summary"]["headline"])

    def test_real_finding_has_estimated_cvss_timings_and_disclaimer(self):
        vuln = (
            "from flask import request\n"
            "def f(cursor):\n"
            "    uid = request.args.get('id')\n"
            "    cursor.execute(f'SELECT * FROM u WHERE id={uid}')\n"
        )
        res = analyze_snippet({"code": vuln, "filename": "app.py", "line": 4, "cwe": "CWE-89", "use_mock": True, "generate_patch": True})
        self.assertEqual(res["ui_state"], "REAL_VULNERABILITY")
        self.assertTrue(res["has_finding"])
        self.assertEqual(res["finding_location"], "app.py:4")
        self.assertTrue(res["verdict"]["cvss_estimated"])
        self.assertIn("slice", res["stage_timings_ms"])
        self.assertIn("triage", res["stage_timings_ms"])
        self.assertIn("patch", res["stage_timings_ms"])
        self.assertIn("not a compliance certification", res["compliance_disclaimer"].lower())

    def test_html_removes_unsupported_claims_and_has_honest_labels(self):
        self.assertNotIn("Ship without noise", HTML_PAGE)
        self.assertNotIn("40%–70%", HTML_PAGE)
        self.assertNotIn("high severity tp", HTML_PAGE.lower())
        self.assertIn("author-written, small, not independent", HTML_PAGE)
        self.assertIn("model-reported,", HTML_PAGE)
        self.assertIn("not a compliance certification", HTML_PAGE.lower())
        self.assertIn("configured model provider", HTML_PAGE.lower())
        self.assertIn("AI-only review, no scanner rules", HTML_PAGE)
        self.assertIn("/api/benchmark-artifacts", HTML_PAGE)
        self.assertIn('name === "multiResultState"', HTML_PAGE)
        self.assertIn("legacyCopyText", HTML_PAGE)
        self.assertIn("sharePreviewBox", HTML_PAGE)


if __name__ == "__main__":
    unittest.main()
