import csv
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List

from eval.evaluate import main as eval_main
from vulnguard.scanner import Finding
from vulnguard.slicer import RepoSlicer, write_slices_jsonl
from vulnguard.triage import (
    AnthropicClient,
    GeminiClient,
    MockHeuristicClient,
    OpenAIClient,
    build_llm_client,
    extract_json_object,
    main as triage_main,
    triage_slice,
)


class _RecordingClient:
    provider = "fake"
    model = "fake-v1"

    def __init__(self, responses: List[Dict[str, Any]]) -> None:
        self._responses = list(responses)
        self.calls: List[tuple[str, str]] = []

    def complete_json(self, system_prompt: str, user_prompt: str) -> Dict[str, Any]:
        self.calls.append((system_prompt, user_prompt))
        return self._responses.pop(0)


class _FailingClient:
    provider = "failing"
    model = "broken"

    def complete_json(self, system_prompt: str, user_prompt: str) -> Dict[str, Any]:
        raise RuntimeError("simulated outage")


def _sample_slice(**overrides: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "finding_id": "f001",
        "rule_id": "python.sqli",
        "path": "app.py",
        "line": 5,
        "end_line": 5,
        "cwe": "CWE-89",
        "message": "SQL injection candidate",
        "enclosing_symbol": "get_user",
        "code_slice": "   4: q = f'SELECT * FROM u WHERE id={uid}'\n   5: cursor.execute(q)",
        "imports": ["from flask import request"],
        "taint": {
            "sources": ["request.args"],
            "sinks": ["cursor.execute"],
            "tainted_variables": ["uid", "q"],
            "mitigations": [],
            "unparameterized_sink": True,
            "confidence": "HIGH",
        },
        "related_symbols": [
            {
                "role": "caller",
                "name": "route_user",
                "path": "routes.py",
                "line": 10,
                "hop": 1,
                "snippet": "  10: return get_user(cursor)",
            }
        ],
    }
    base.update(overrides)
    return base


class TestTriage(unittest.TestCase):
    def test_extract_json_object_variants(self):
        self.assertEqual(extract_json_object('{"verdict": "TP"}'), {"verdict": "TP"})
        fenced = 'Sure! Here is JSON:\n```json\n{"verdict": "FALSE_POSITIVE", "confidence": 0.9}\n```'
        self.assertEqual(extract_json_object(fenced)["verdict"], "FALSE_POSITIVE")
        noisy = 'analysis prefix {"verdict": "NEEDS_REVIEW"} trailing note'
        self.assertEqual(extract_json_object(noisy)["verdict"], "NEEDS_REVIEW")
        with self.assertRaises(ValueError):
            extract_json_object("no json here at all")

    def test_two_pass_auditor_and_defense_and_clamping(self):
        client = _RecordingClient([
            {
                "is_reachable": True,
                "exploitable": True,
                "cwe": "CWE-89",
                "cvss_estimate": 9.1,
                "confidence": 0.9,
                "rationale": "Untrusted uid flows straight into execute()",
                "recommended_fix": "Use parameterized query",
            },
            {
                "verdict": "TP",
                "confidence": 1.7,  # should clamp to 1.0
                "cwe": "CWE-89",
                "cvss_estimate": 15.0,  # should clamp to 10.0
                "is_reachable": True,
                "framework_mitigation": None,
                "defense_rationale": "No parameterization visible.",
                "recommended_fix": "cursor.execute('SELECT * FROM u WHERE id=%s', (uid,))",
            },
        ])
        verdict = triage_slice(_sample_slice(), client, single_pass=False)
        self.assertEqual(len(client.calls), 2)
        self.assertIn("RELATED_CALL_GRAPH", client.calls[0][1])
        self.assertIn("AUDITOR_ASSESSMENT_JSON", client.calls[1][1])
        self.assertEqual(verdict.verdict, "TRUE_POSITIVE")
        self.assertEqual(verdict.confidence, 1.0)
        # Model-invented CVSS (15.0) is ignored; fixed CWE-89 estimated map (8.8) is used.
        self.assertEqual(verdict.cvss_estimate, 8.8)
        self.assertTrue(verdict.cvss_estimated)
        self.assertIn("Untrusted uid", verdict.auditor_rationale)
        self.assertIsNone(verdict.error)

    def test_single_pass_mode(self):
        client = _RecordingClient([
            {
                "verdict": "FALSE_POSITIVE",
                "confidence": 0.88,
                "cwe": "CWE-89",
                "cvss_estimate": 0.0,
                "is_reachable": False,
                "framework_mitigation": "parameterized_sql_query",
                "auditor_rationale": "Constant SQL string",
                "defense_rationale": "Bound parameter tuple passed",
                "recommended_fix": "",
            }
        ])
        verdict = triage_slice(_sample_slice(), client, single_pass=True)
        self.assertEqual(len(client.calls), 1)
        self.assertEqual(verdict.verdict, "FALSE_POSITIVE")
        self.assertEqual(verdict.framework_mitigation, "parameterized_sql_query")

    def test_fail_safe_on_error_and_missing_slice(self):
        v1 = triage_slice(_sample_slice(), _FailingClient())
        self.assertEqual(v1.verdict, "NEEDS_REVIEW")
        self.assertIn("RuntimeError", v1.error or "")

        broken_slice = {"finding_id": "bad", "cwe": "CWE-89", "code_slice": "", "error": "File not found"}
        v2 = triage_slice(broken_slice, MockHeuristicClient())
        self.assertEqual(v2.verdict, "NEEDS_REVIEW")
        self.assertEqual(v2.error, "File not found")

    def test_provider_adapters_request_and_response_shaping(self):
        captured: List[tuple[str, Dict[str, str], Dict[str, Any]]] = []

        def fake_openai(url: str, headers: Dict[str, str], payload: Dict[str, Any], timeout: float) -> Dict[str, Any]:
            captured.append((url, headers, payload))
            return {"choices": [{"message": {"content": '{"verdict": "TRUE_POSITIVE"}'}}]}

        oa = OpenAIClient(api_key="sk-test", model="gpt-4o-mini", transport=fake_openai)
        self.assertEqual(oa.complete_json("sys", "usr"), {"verdict": "TRUE_POSITIVE"})
        self.assertEqual(captured[-1][1]["Authorization"], "Bearer sk-test")

        def fake_anthropic(url: str, headers: Dict[str, str], payload: Dict[str, Any], timeout: float) -> Dict[str, Any]:
            captured.append((url, headers, payload))
            return {"content": [{"type": "text", "text": '```json\n{"verdict": "FALSE_POSITIVE"}\n```'}]}

        an = AnthropicClient(api_key="ant-test", transport=fake_anthropic)
        self.assertEqual(an.complete_json("sys", "usr"), {"verdict": "FALSE_POSITIVE"})
        self.assertEqual(captured[-1][1]["x-api-key"], "ant-test")

        def fake_gemini(url: str, headers: Dict[str, str], payload: Dict[str, Any], timeout: float) -> Dict[str, Any]:
            captured.append((url, headers, payload))
            return {"candidates": [{"content": {"parts": [{"text": '{"verdict": "NEEDS_REVIEW"}'}]}}]}

        gm = GeminiClient(api_key="gm-test", transport=fake_gemini)
        self.assertEqual(gm.complete_json("sys", "usr"), {"verdict": "NEEDS_REVIEW"})
        self.assertEqual(captured[-1][1]["x-goog-api-key"], "gm-test")
        self.assertNotIn("gm-test", captured[-1][0])

        with self.assertRaises(ValueError):
            build_llm_client(provider="openai", api_key="")
        with self.assertRaises(ValueError):
            build_llm_client(provider="unknown_vendor")

    def test_end_to_end_slicer_triage_evaluate_pipeline(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "vuln.py").write_text(
                "from flask import request\n"
                "def bad(cursor):\n"
                "    uid = request.args.get('id')\n"
                "    q = f'SELECT * FROM users WHERE id = {uid}'\n"
                "    cursor.execute(q)\n",
                encoding="utf-8",
            )
            (root / "safe.py").write_text(
                "from flask import request\n"
                "def good(cursor):\n"
                "    uid = request.args.get('id')\n"
                "    cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))\n",
                encoding="utf-8",
            )
            findings = [
                Finding("f_tp", "py.sqli", "vuln.py", 5, 5, "ERROR", "CWE-89", "sqli"),
                Finding("f_fp", "py.sqli", "safe.py", 4, 4, "ERROR", "CWE-89", "sqli"),
            ]
            slices = RepoSlicer(root).slice_all(findings)
            slices_jsonl = root / "slices.jsonl"
            write_slices_jsonl(slices, slices_jsonl)

            verdicts_jsonl = root / "verdicts.jsonl"
            verdicts_csv = root / "verdicts.csv"
            rc = triage_main([
                str(slices_jsonl),
                str(verdicts_jsonl),
                "--out-csv",
                str(verdicts_csv),
                "--provider",
                "mock",
            ])
            self.assertEqual(rc, 0)

            gt_csv = root / "gt.csv"
            raw_csv = root / "raw.csv"
            metrics_json = root / "metrics.json"
            with open(gt_csv, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=["finding_id", "label"])
                w.writeheader()
                w.writerow({"finding_id": "f_tp", "label": "TP"})
                w.writerow({"finding_id": "f_fp", "label": "FP"})
            with open(raw_csv, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=["finding_id"])
                w.writeheader()
                w.writerow({"finding_id": "f_tp"})
                w.writerow({"finding_id": "f_fp"})

            rc_eval = eval_main([
                str(gt_csv),
                str(verdicts_csv),
                "--baseline",
                str(raw_csv),
                "--json",
                str(metrics_json),
            ])
            self.assertEqual(rc_eval, 0)
            metrics = json.loads(metrics_json.read_text(encoding="utf-8"))
            self.assertEqual(metrics["precision"], 1.0)
            self.assertEqual(metrics["recall"], 1.0)
            self.assertEqual(metrics["fp_suppression_yield"], 1.0)


if __name__ == "__main__":
    unittest.main()
