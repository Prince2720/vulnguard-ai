import csv
import json
import tempfile
import unittest
from pathlib import Path

from vulnguard.pipeline import main as pipeline_main
from vulnguard.scanner import normalize, write_jsonl


class TestPipelineOrchestrator(unittest.TestCase):
    def test_end_to_end_pipeline_from_candidates(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "target"
            out = Path(td) / "out"
            root.mkdir()

            vuln = root / "vuln.py"
            safe = root / "safe.py"
            vuln.write_text(
                "from flask import request\n"
                "def bad(cursor):\n"
                "    uid = request.args.get('id')\n"
                "    cursor.execute(f'SELECT * FROM users WHERE id = {uid}')\n",
                encoding="utf-8",
            )
            safe.write_text(
                "from flask import request\n"
                "def good(cursor):\n"
                "    uid = request.args.get('id')\n"
                "    cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))\n",
                encoding="utf-8",
            )

            raw = {
                "results": [
                    {
                        "check_id": "py.sqli",
                        "path": str(vuln),
                        "start": {"line": 4},
                        "end": {"line": 4},
                        "extra": {"severity": "ERROR", "message": "sqli", "metadata": {"cwe": ["CWE-89"]}},
                    },
                    {
                        "check_id": "py.sqli",
                        "path": str(safe),
                        "start": {"line": 4},
                        "end": {"line": 4},
                        "extra": {"severity": "WARNING", "message": "sqli", "metadata": {"cwe": ["CWE-89"]}},
                    },
                ]
            }
            findings = normalize(raw, root)
            cand_jsonl = Path(td) / "saved_candidates.jsonl"
            write_jsonl(findings, cand_jsonl)

            labels_csv = Path(td) / "labels.csv"
            with open(labels_csv, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=["finding_id", "label"])
                w.writeheader()
                w.writerow({"finding_id": findings[0].finding_id, "label": "TP"})
                w.writerow({"finding_id": findings[1].finding_id, "label": "FP"})

            cache_path = Path(td) / "cache.json"
            rc = pipeline_main([
                str(root),
                str(out),
                "--from-candidates", str(cand_jsonl),
                "--provider", "mock",
                "--mode", "adaptive",
                "--workers", "2",
                "--cache", str(cache_path),
                "--labels", str(labels_csv),
            ])
            self.assertEqual(rc, 0)

            for expected in (
                "candidates.csv",
                "candidates.jsonl",
                "candidates.sarif",
                "slices.jsonl",
                "verdicts.jsonl",
                "verdicts.csv",
                "patches.jsonl",
                "pr_comment.md",
                "pr_payload.json",
                "eval_metrics.json",
                "run_summary.json",
            ):
                self.assertTrue((out / expected).is_file(), f"Missing artifact: {expected}")

            summary = json.loads((out / "run_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["counts"]["candidates"], 2)
            self.assertEqual(summary["counts"]["true_positives"], 1)
            self.assertEqual(summary["counts"]["false_positives"], 1)
            self.assertEqual(summary["counts"]["patches_valid"], 1)
            self.assertEqual(summary["counts"]["pr_blocking"], 1)
            self.assertTrue(summary["should_block"])
            self.assertIn("total", summary["stage_timings_ms"])
            self.assertEqual(summary["eval_metrics"]["fp_suppression_yield"], 1.0)

            # Second run should hit cache for both findings.
            rc2 = pipeline_main([
                str(root),
                str(out),
                "--from-candidates", str(cand_jsonl),
                "--provider", "mock",
                "--mode", "adaptive",
                "--cache", str(cache_path),
            ])
            self.assertEqual(rc2, 0)
            summary2 = json.loads((out / "run_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary2["counts"]["cache_hits"], 2)


if __name__ == "__main__":
    unittest.main()
