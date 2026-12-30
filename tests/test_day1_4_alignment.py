import csv
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List

from eval.evaluate import main as eval_main
from vulnguard.scanner import normalize, to_sarif, write_csv, write_jsonl, write_sarif
from vulnguard.slicer import RepoSlicer, load_findings_auto, write_slices_jsonl
from vulnguard.triage import main as triage_main, triage_slice


class _ScriptedClient:
    provider = "scripted"
    model = "s-v1"

    def __init__(self, responses: List[Dict[str, Any]]) -> None:
        self._responses = list(responses)
        self.prompts: List[str] = []

    def complete_json(self, system_prompt: str, user_prompt: str) -> Dict[str, Any]:
        self.prompts.append(user_prompt)
        return self._responses.pop(0)


class TestDay1To4Alignment(unittest.TestCase):
    def test_scanner_dataflow_trace_and_sarif_export(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "routes.py"
            sink = root / "db.py"
            src.write_text("def handle(req):\n    uid = req.args.get('id')\n    return run(uid)\n", encoding="utf-8")
            sink.write_text("def run(uid):\n    cursor.execute(f'SELECT * FROM u WHERE id={uid}')\n", encoding="utf-8")

            raw = {
                "results": [{
                    "check_id": "python.sqli.taint",
                    "path": str(sink),
                    "start": {"line": 2},
                    "end": {"line": 2},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Tainted SQL execution",
                        "metadata": {"cwe": ["CWE-89"]},
                        "dataflow_trace": {
                            "taint_source": [
                                "CliLoc",
                                [{"path": str(src), "start": {"line": 2, "col": 11}}, "req.args.get('id')"],
                            ],
                            "intermediate_vars": [{
                                "location": {"path": str(src), "start": {"line": 3, "col": 16}},
                                "content": "uid",
                            }],
                            "taint_sink": [
                                "CliLoc",
                                [{"path": str(sink), "start": {"line": 2, "col": 5}}, "cursor.execute(...)"],
                            ],
                        },
                    },
                }]
            }

            findings = normalize(raw, root)
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertTrue(f.dataflow_trace)
            trace = json.loads(f.dataflow_trace)
            self.assertEqual(trace["source"]["path"], "routes.py")
            self.assertEqual(trace["source"]["line"], 2)
            self.assertEqual(len(trace["intermediates"]), 1)
            self.assertEqual(trace["sink"]["path"], "db.py")

            sarif = to_sarif(findings)
            self.assertEqual(sarif["version"], "2.1.0")
            res0 = sarif["runs"][0]["results"][0]
            self.assertEqual(res0["level"], "error")
            self.assertEqual(res0["partialFingerprints"]["vulnguardFindingId/v1"], f.finding_id)
            flow_locs = res0["codeFlows"][0]["threadFlows"][0]["locations"]
            self.assertEqual(len(flow_locs), 3)
            self.assertEqual(flow_locs[0]["location"]["physicalLocation"]["artifactLocation"]["uri"], "routes.py")

            sarif_path = root / "out.sarif"
            jsonl_path = root / "out.jsonl"
            write_sarif(findings, sarif_path)
            write_jsonl(findings, jsonl_path)
            self.assertTrue(sarif_path.is_file())
            self.assertTrue(jsonl_path.is_file())

            # Slicer loads JSONL and pulls cross-file Semgrep trace snippets.
            loaded = load_findings_auto(jsonl_path)
            slc = RepoSlicer(root).slice_finding(loaded[0])
            self.assertIsNotNone(slc.dataflow_trace)
            self.assertTrue(any(ts["role"] == "source" and ts["path"] == "routes.py" for ts in slc.trace_snippets))
            self.assertTrue(any(s.startswith("semgrep_trace:") for s in slc.taint.sources))

    def test_adaptive_triage_triggers_second_pass_selectively(self):
        base_slice = {
            "finding_id": "id_a",
            "rule_id": "py.rule",
            "path": "a.py",
            "line": 2,
            "end_line": 2,
            "severity": "WARNING",
            "cwe": "CWE-89",
            "message": "m",
            "enclosing_symbol": "fn",
            "code_slice": "   2: cursor.execute('SELECT 1', (x,))",
            "taint": {"sources": [], "sinks": [], "mitigations": ["parameterized_sql_query"], "unparameterized_sink": False},
            "dataflow_trace": {"source": {"path": "a.py", "line": 1, "content": "x"}, "sink": None, "intermediates": []},
            "trace_snippets": [{"role": "source", "path": "a.py", "line": 1, "snippet": "   1: x = req.args.get('id')"}],
        }

        # Case 1: Confident FALSE_POSITIVE -> stays at 1 pass!
        c1 = _ScriptedClient([{
            "verdict": "FALSE_POSITIVE",
            "confidence": 0.92,
            "cwe": "CWE-89",
            "cvss_estimate": 0.0,
            "is_reachable": False,
            "framework_mitigation": "parameterized_sql_query",
            "auditor_rationale": "Constant SQL",
            "defense_rationale": "Parameterized query",
            "recommended_fix": "",
        }])
        v1 = triage_slice(base_slice, c1, mode="adaptive")
        self.assertEqual(len(c1.prompts), 1)
        self.assertFalse(v1.second_pass_triggered)
        self.assertIn("DATAFLOW_TRACE_JSON", c1.prompts[0])
        self.assertIn("SEMGREP_TRACE_CONTEXT", c1.prompts[0])

        # Case 2: Low-confidence verdict -> escalates to 2nd pass!
        c2 = _ScriptedClient([
            {
                "verdict": "FALSE_POSITIVE",
                "confidence": 0.55,
                "cwe": "CWE-89",
                "cvss_estimate": 2.0,
                "is_reachable": True,
                "framework_mitigation": None,
                "auditor_rationale": "Unsure",
                "defense_rationale": "Weak mitigation",
                "recommended_fix": "",
            },
            {
                "verdict": "TRUE_POSITIVE",
                "confidence": 0.85,
                "cwe": "CWE-89",
                "cvss_estimate": 8.0,
                "is_reachable": True,
                "framework_mitigation": None,
                "defense_rationale": "Verified dynamic query path",
                "recommended_fix": "Use bound parameters",
            },
        ])
        v2 = triage_slice(base_slice, c2, mode="adaptive")
        self.assertEqual(len(c2.prompts), 2)
        self.assertTrue(v2.second_pass_triggered)
        self.assertEqual(v2.second_pass_reason, "low_confidence")
        # Initial FP vs verify TP disagreement MUST escalate safely to NEEDS_REVIEW.
        self.assertEqual(v2.verdict, "NEEDS_REVIEW")
        self.assertEqual(v2.reason_code, "SECOND_REVIEW_DISAGREED")

        # Case 3: High-severity TRUE_POSITIVE -> escalates to 2nd pass!
        high_slice = dict(base_slice, severity="ERROR")
        c3 = _ScriptedClient([
            {
                "verdict": "TRUE_POSITIVE",
                "confidence": 0.90,
                "cwe": "CWE-89",
                "cvss_estimate": 8.6,
                "is_reachable": True,
                "framework_mitigation": None,
                "auditor_rationale": "Direct flow",
                "defense_rationale": "None",
                "recommended_fix": "Parameterize",
            },
            {
                "verdict": "TRUE_POSITIVE",
                "confidence": 0.93,
                "cwe": "CWE-89",
                "cvss_estimate": 8.6,
                "is_reachable": True,
                "framework_mitigation": None,
                "defense_rationale": "Confirmed no sanitizer",
                "recommended_fix": "Parameterize",
            },
        ])
        v3 = triage_slice(high_slice, c3, mode="adaptive")
        self.assertEqual(len(c3.prompts), 2)
        self.assertTrue(v3.second_pass_triggered)
        self.assertEqual(v3.second_pass_reason, "high_severity_tp")

    def test_full_day1_to_4_chain_with_mock_provider(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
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
            cand_csv = root / "cand.csv"
            cand_jsonl = root / "cand.jsonl"
            write_csv(findings, cand_csv)
            write_jsonl(findings, cand_jsonl)

            slices_jsonl = root / "slices.jsonl"
            write_slices_jsonl(RepoSlicer(root).slice_all(load_findings_auto(cand_jsonl)), slices_jsonl)

            verdicts_jsonl = root / "verdicts.jsonl"
            verdicts_csv = root / "verdicts.csv"
            self.assertEqual(
                triage_main([
                    str(slices_jsonl),
                    str(verdicts_jsonl),
                    "--out-csv",
                    str(verdicts_csv),
                    "--mode",
                    "adaptive",
                    "--provider",
                    "mock",
                ]),
                0,
            )

            rows = [json.loads(line) for line in verdicts_jsonl.read_text(encoding="utf-8").splitlines()]
            by_verdict = {r["verdict"]: r for r in rows}
            # In adaptive mock mode: TP (high sev) escalated to 2nd pass; confident FP stayed at 1 pass!
            self.assertTrue(by_verdict["TRUE_POSITIVE"]["second_pass_triggered"])
            self.assertFalse(by_verdict["FALSE_POSITIVE"]["second_pass_triggered"])

            gt_csv = root / "gt.csv"
            with open(gt_csv, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=["finding_id", "label"])
                w.writeheader()
                w.writerow({"finding_id": findings[0].finding_id, "label": "TP"})
                w.writerow({"finding_id": findings[1].finding_id, "label": "FP"})

            self.assertEqual(
                eval_main([str(gt_csv), str(verdicts_csv), "--baseline", str(cand_csv)]),
                0,
            )


if __name__ == "__main__":
    unittest.main()
