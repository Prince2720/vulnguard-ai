import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

from vulnguard.pr_comment import (
    build_pr_report,
    main as pr_main,
    post_github_pr_comment,
)
from vulnguard.sca import (
    OSV_BATCH_URL,
    discover_dependencies,
    scan_dependencies,
)


class TestScaAndPrDelivery(unittest.TestCase):
    def test_discover_requirements_and_pyproject_dependencies(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "requirements.txt").write_text(
                "# comment\n"
                "-r base.txt\n"
                "Django==4.2.1 # pinned\n"
                "requests[socks]==2.31.0; python_version >= '3.9'\n"
                "flask>=2.0\n",
                encoding="utf-8",
            )
            (root / "pyproject.toml").write_text(
                '[project]\n'
                'name = "demo"\n'
                'dependencies = ["PyYAML==6.0", "click>=8.0"]\n'
                '[project.optional-dependencies]\n'
                'dev = ["pytest==8.1.0"]\n',
                encoding="utf-8",
            )
            deps = discover_dependencies(root)
            pinned = {(d.name, d.version, d.manifest_path) for d in deps if d.version}
            self.assertIn(("django", "4.2.1", "requirements.txt"), pinned)
            self.assertIn(("requests", "2.31.0", "requirements.txt"), pinned)
            self.assertIn(("pyyaml", "6.0", "pyproject.toml"), pinned)
            self.assertIn(("pytest", "8.1.0", "pyproject.toml"), pinned)

    def test_scan_dependencies_with_mock_osv_transport(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "requirements.txt").write_text("Django==4.2.1\nrequests==2.31.0\n", encoding="utf-8")

            def fake_osv(url: str, payload: Optional[Dict[str, Any]], timeout: float) -> Dict[str, Any]:
                if url == OSV_BATCH_URL:
                    return {
                        "results": [
                            {"vulns": [{"id": "GHSA-aaaa-1111"}]},
                            {"vulns": [{"id": "GHSA-bbbb-2222"}]},
                        ]
                    }
                if url.endswith("GHSA-aaaa-1111"):
                    return {
                        "id": "GHSA-aaaa-1111",
                        "aliases": ["CVE-2023-99999"],
                        "summary": "SQL injection in Django",
                        "database_specific": {"severity": "CRITICAL"},
                        "affected": [{
                            "package": {"name": "django"},
                            "ranges": [{"events": [{"introduced": "4.2.0"}, {"fixed": "4.2.2"}]}],
                        }],
                    }
                if url.endswith("GHSA-bbbb-2222"):
                    return {
                        "id": "GHSA-bbbb-2222",
                        "aliases": ["CVE-2023-11111"],
                        "summary": "Minor issue",
                        "severity": [{"type": "CVSS_V3", "score": 3.5}],
                        "affected": [],
                    }
                raise AssertionError(f"Unexpected URL: {url}")

            findings = scan_dependencies(root, transport=fake_osv)
            self.assertEqual(len(findings), 2)
            top = findings[0]
            self.assertEqual(top.package, "django")
            self.assertEqual(top.cve_ids, ["CVE-2023-99999"])
            self.assertEqual(top.fixed_version, "4.2.2")
            self.assertEqual(top.recommended_upgrade, "django>=4.2.2")
            self.assertGreaterEqual(top.cvss_score, 7.0)
            self.assertTrue(top.cvss_estimated)

            low = findings[1]
            self.assertEqual(low.cvss_score, 3.5)
            self.assertFalse(low.cvss_estimated)

    def test_pr_comment_cvss_gating_and_patch_honesty(self):
        verdicts = [
            {"finding_id": "tp_hi", "verdict": "TRUE_POSITIVE", "cwe": "CWE-89", "cvss_estimate": 8.6, "auditor_rationale": "SQLi"},
            {"finding_id": "tp_unver", "verdict": "TRUE_POSITIVE", "cwe": "CWE-78", "cvss_estimate": 9.0, "auditor_rationale": "CMDi"},
            {"finding_id": "tp_lo", "verdict": "TRUE_POSITIVE", "cwe": "CWE-200", "cvss_estimate": 4.2},
            {"finding_id": "rev", "verdict": "NEEDS_REVIEW", "cwe": "CWE-79", "cvss_estimate": 5.0},
            {"finding_id": "fp1", "verdict": "FALSE_POSITIVE", "cwe": "CWE-89", "cvss_estimate": 0.0},
        ]
        slices = [
            {"finding_id": "tp_hi", "path": "db.py", "line": 10},
            {"finding_id": "tp_unver", "path": "cmd.py", "line": 22},
            {"finding_id": "tp_lo", "path": "log.py", "line": 5},
        ]
        patches = [
            {"finding_id": "tp_hi", "unified_diff": "--- a/db.py\n+++ b/db.py\n@@ -1 +1 @@\n-bad\n+good\n"},
            {"finding_id": "tp_unver", "unified_diff": "--- a/cmd.py\n+++ b/cmd.py\n@@ -1 +1 @@\n-bad\n+good\n"},
        ]
        sandbox = [
            {"finding_id": "tp_hi", "status": "PASSED"},
            {"finding_id": "tp_unver", "status": "ERROR"},
        ]
        sca = [
            {"vuln_id": "GHSA-1", "cve_ids": ["CVE-2023-99999"], "package": "django", "installed_version": "4.2.1", "cvss_score": 9.5, "cvss_estimated": True, "severity": "CRITICAL", "manifest_path": "requirements.txt", "recommended_upgrade": "django>=4.2.2"},
            {"vuln_id": "GHSA-2", "cve_ids": [], "package": "requests", "installed_version": "2.31.0", "cvss_score": 3.5, "severity": "LOW", "manifest_path": "requirements.txt", "recommended_upgrade": ""},
        ]

        rep = build_pr_report(verdicts, slices, patches, sandbox, sca, cvss_threshold=7.0)
        self.assertTrue(rep.should_block)
        self.assertEqual(rep.blocking_sast_count, 2)
        self.assertEqual(rep.blocking_sca_count, 1)
        self.assertEqual(rep.summary_sast_count, 2)
        self.assertEqual(rep.summary_sca_count, 1)
        self.assertEqual(rep.suppressed_fp_count, 1)
        self.assertEqual(len(rep.inline_comments), 2)
        self.assertIn("VERIFIED (sandbox tests PASSED)", rep.inline_comments[0].body)
        self.assertIn("NOT VERIFIED (ERROR)", rep.inline_comments[1].body)
        self.assertIn("django>=4.2.2", rep.markdown_body)
        self.assertIn("Non-blocking summary", rep.markdown_body)
        self.assertNotIn("fp1", rep.markdown_body)

    def test_pr_comment_cli_exit_code_and_github_poster(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            v_file = root / "verdicts.jsonl"
            s_file = root / "slices.jsonl"
            md_file = root / "comment.md"
            j_file = root / "payload.json"
            v_file.write_text(
                json.dumps({"finding_id": "1", "verdict": "TRUE_POSITIVE", "cwe": "CWE-89", "cvss_estimate": 8.0}) + "\n",
                encoding="utf-8",
            )
            s_file.write_text(
                json.dumps({"finding_id": "1", "path": "a.py", "line": 3}) + "\n",
                encoding="utf-8",
            )

            rc = pr_main([
                str(v_file), str(md_file),
                "--slices", str(s_file),
                "--out-json", str(j_file),
                "--fail-on-blocking",
            ])
            self.assertEqual(rc, 1)
            payload = json.loads(j_file.read_text(encoding="utf-8"))
            self.assertTrue(payload["should_block"])

            sent: List[tuple[str, Dict[str, str], Dict[str, Any]]] = []

            def fake_post(url: str, headers: Dict[str, str], body: Dict[str, Any], timeout: float) -> Dict[str, Any]:
                sent.append((url, headers, body))
                return {"id": 99}

            resp = post_github_pr_comment("org/repo", 42, "ghp_test", "hello", poster=fake_post)
            self.assertEqual(resp["id"], 99)
            self.assertEqual(sent[0][0], "https://api.github.com/repos/org/repo/issues/42/comments")
            self.assertEqual(sent[0][1]["Authorization"], "Bearer ghp_test")


if __name__ == "__main__":
    unittest.main()
