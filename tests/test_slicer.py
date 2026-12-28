import csv
import json
import tempfile
import unittest
from pathlib import Path

from vulnguard.scanner import Finding
from vulnguard.slicer import (
    RepoSlicer,
    analyze_taint,
    estimate_tokens,
    load_findings_csv,
    main as slicer_main,
    write_slices_jsonl,
)


def _make_finding(path: str, line: int, end_line: int | None = None, fid: str = "abc123") -> Finding:
    return Finding(
        finding_id=fid,
        rule_id="python.lang.security.audit.test",
        path=path,
        line=line,
        end_line=end_line or line,
        severity="ERROR",
        cwe="CWE-89",
        message="Potential SQL injection",
    )


class TestSlicer(unittest.TestCase):
    def test_intraprocedural_sqli_fstring_and_concat(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            app = root / "app.py"
            app.write_text(
                "from flask import request\n"
                "def get_user(cursor):\n"
                "    user_id = request.args.get('id')\n"
                "    query = f'SELECT * FROM users WHERE id = {user_id}'\n"
                "    cursor.execute(query)\n",
                encoding="utf-8",
            )
            slicer = RepoSlicer(root)
            res = slicer.slice_finding(_make_finding("app.py", 5))
            self.assertEqual(res.enclosing_symbol, "get_user")
            self.assertTrue(res.taint.unparameterized_sink)
            self.assertEqual(res.taint.confidence, "HIGH")
            self.assertIn("user_id", res.taint.tainted_variables)
            self.assertIn("request.args", res.taint.sources)
            self.assertIn("cursor.execute", res.taint.sinks)
            self.assertIsNone(res.error)

    def test_parameterized_sql_marks_mitigation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            app = root / "safe.py"
            app.write_text(
                "from flask import request\n"
                "def get_user_safe(cursor):\n"
                "    user_id = request.args.get('id')\n"
                "    cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))\n",
                encoding="utf-8",
            )
            slicer = RepoSlicer(root)
            res = slicer.slice_finding(_make_finding("safe.py", 4))
            self.assertFalse(res.taint.unparameterized_sink)
            self.assertIn("parameterized_sql_query", res.taint.mitigations)
            self.assertNotEqual(res.taint.confidence, "HIGH")

    def test_cross_file_caller_and_callee_resolution(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "helpers.py").write_text(
                "def build_query(uid):\n"
                "    return 'SELECT * FROM users WHERE id = ' + str(uid)\n",
                encoding="utf-8",
            )
            (root / "service.py").write_text(
                "from helpers import build_query\n"
                "def fetch_user(cursor, uid):\n"
                "    sql = build_query(uid)\n"
                "    return cursor.execute(sql)\n",
                encoding="utf-8",
            )
            (root / "routes.py").write_text(
                "from service import fetch_user\n"
                "@app.route('/user')\n"
                "def user_route(cursor):\n"
                "    return fetch_user(cursor, '1')\n",
                encoding="utf-8",
            )
            slicer = RepoSlicer(root, max_hops=2)
            res = slicer.slice_finding(_make_finding("service.py", 4))
            self.assertEqual(res.enclosing_symbol, "fetch_user")
            roles_and_names = {(r.role, r.name, r.path) for r in res.related_symbols}
            self.assertIn(("callee", "build_query", "helpers.py"), roles_and_names)
            self.assertIn(("caller", "user_route", "routes.py"), roles_and_names)

    def test_fastapi_route_param_and_cmd_injection_signal(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "api.py").write_text(
                "import subprocess\n"
                "@app.get('/ping')\n"
                "def ping(host: str):\n"
                "    return subprocess.run(f'ping -c 1 {host}', shell=True)\n",
                encoding="utf-8",
            )
            res = RepoSlicer(root).slice_finding(_make_finding("api.py", 4))
            self.assertIn("host", res.taint.tainted_variables)
            self.assertIn("route_param:host", res.taint.sources)
            self.assertIn("subprocess.run", res.taint.sinks)
            self.assertTrue(res.taint.unparameterized_sink)

    def test_safe_yaml_and_shlex_quote_mitigations(self):
        import ast

        code = (
            "import yaml, shlex, subprocess\n"
            "def f(raw, arg):\n"
            "    data = yaml.load(raw, Loader=yaml.SafeLoader)\n"
            "    cmd = shlex.quote(arg)\n"
            "    return data, subprocess.run(['echo', cmd])\n"
        )
        fn = ast.parse(code).body[1]
        taint = analyze_taint(fn)
        self.assertIn("yaml_safe_loader", taint.mitigations)
        self.assertIn("shlex_quote", taint.mitigations)
        self.assertIn("subprocess_arg_list", taint.mitigations)
        self.assertFalse(taint.unparameterized_sink)

    def test_token_budget_enforced_strictly(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            body_lines = [f"    x_{i} = '{'a' * 80}'" for i in range(400)]
            source = "def huge():\n" + "\n".join(body_lines) + "\n    eval(x_200)\n"
            (root / "big.py").write_text(source, encoding="utf-8")
            slicer = RepoSlicer(root, max_tokens=1200)
            res = slicer.slice_finding(_make_finding("big.py", 402))
            self.assertTrue(res.truncated)
            self.assertLessEqual(res.estimated_tokens, 1200)
            self.assertLess(estimate_tokens(res.code_slice), 1200)
            self.assertIn("eval(x_200)", res.code_slice)

    def test_syntax_error_fallback_and_path_traversal_guard(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "broken.py").write_text("def oops(:\n    eval(x)\n", encoding="utf-8")
            slicer = RepoSlicer(root)
            res = slicer.slice_finding(_make_finding("broken.py", 2))
            self.assertEqual(res.enclosing_symbol, "<syntax_error_fallback>")
            self.assertIn("eval(x)", res.code_slice)
            self.assertIsNotNone(res.error)

            esc = slicer.slice_finding(_make_finding("../outside.py", 1))
            self.assertEqual(esc.enclosing_symbol, "<outside_root>")
            self.assertIsNotNone(esc.error)

    def test_cli_round_trip_csv_to_jsonl(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "mod.py").write_text("def run(x):\n    return eval(x)\n", encoding="utf-8")
            cand_csv = root / "candidates.csv"
            out_jsonl = root / "slices.jsonl"
            with open(cand_csv, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(
                    f,
                    fieldnames=["finding_id", "rule_id", "path", "line", "end_line", "severity", "cwe", "message"],
                )
                w.writeheader()
                w.writerow({
                    "finding_id": "id1",
                    "rule_id": "demo.eval",
                    "path": "mod.py",
                    "line": 2,
                    "end_line": 2,
                    "severity": "ERROR",
                    "cwe": "CWE-94",
                    "message": "avoid eval",
                })

            rc = slicer_main([str(root), str(cand_csv), str(out_jsonl), "--max-tokens", "2000"])
            self.assertEqual(rc, 0)
            rows = [json.loads(line) for line in out_jsonl.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["finding_id"], "id1")
            self.assertEqual(rows[0]["enclosing_symbol"], "run")
            self.assertIn("eval", rows[0]["taint"]["sinks"])

            loaded = load_findings_csv(cand_csv)
            write_slices_jsonl(RepoSlicer(root).slice_all(loaded), root / "slices2.jsonl")
            self.assertTrue((root / "slices2.jsonl").exists())


if __name__ == "__main__":
    unittest.main()
