import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from vulnguard.patcher import (
    extract_modified_files,
    generate_patch,
    main as patcher_main,
    validate_diff_paths,
)
from vulnguard.sandbox import (
    build_hardened_docker_cmd,
    main as sandbox_main,
    verify_patch,
)
from vulnguard.triage import MockHeuristicClient


class _StaticPatchClient:
    provider = "static"
    model = "p-v1"

    def __init__(self, diff: str, summary: str = "fix") -> None:
        self.diff = diff
        self.summary = summary

    def complete_json(self, system_prompt: str, user_prompt: str) -> Dict[str, Any]:
        return {"unified_diff": self.diff, "summary": self.summary}


def _fake_runner_factory(docker_ok: bool = True, test_rc: int = 0, raise_timeout: bool = False):
    calls = []

    def runner(cmd: Sequence[str], cwd: Optional[Path], timeout: float) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        if cmd[0] == "git":
            return subprocess.run(list(cmd), cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout)
        if cmd[0] == "docker" and cmd[1] == "info":
            return subprocess.CompletedProcess(list(cmd), 0 if docker_ok else 1, "", "no docker" if not docker_ok else "")
        if cmd[0] == "docker" and cmd[1] == "run":
            if raise_timeout:
                raise subprocess.TimeoutExpired(list(cmd), timeout)
            out = "3 passed" if test_rc == 0 else "1 failed"
            return subprocess.CompletedProcess(list(cmd), test_rc, out, "")
        raise AssertionError(f"Unexpected command: {cmd}")

    return runner, calls


class TestPatcherAndSandbox(unittest.TestCase):
    def test_diff_path_extraction_and_safety_guards(self):
        diff = (
            "diff --git a/app/db.py b/app/db.py\n"
            "--- a/app/db.py\n"
            "+++ b/app/db.py\n"
            "@@ -1 +1 @@\n-x\n+y\n"
        )
        self.assertEqual(extract_modified_files(diff), ["app/db.py"])
        self.assertTrue(validate_diff_paths(["app/db.py"], allowed_files=["app/db.py"])[0])
        self.assertFalse(validate_diff_paths(["../evil.py"])[0])
        self.assertFalse(validate_diff_paths(["/etc/passwd"])[0])
        self.assertFalse(validate_diff_paths(["C:/Windows/win.ini"])[0])
        self.assertFalse(validate_diff_paths([".github/workflows/ci.yml"])[0])
        self.assertFalse(validate_diff_paths([".git/config"])[0])
        self.assertFalse(validate_diff_paths(["other.py"], allowed_files=["app/db.py"])[0])

    def test_mock_patch_passes_git_apply_and_ast_syntax(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "db.py").write_text(
                "def get_user(cursor, uid):\n"
                "    cursor.execute(f'SELECT * FROM users WHERE id = {uid}')\n",
                encoding="utf-8",
            )
            slc = {
                "finding_id": "f1",
                "rule_id": "py.sqli",
                "path": "db.py",
                "line": 2,
                "end_line": 2,
                "cwe": "CWE-89",
                "code_slice": "2: cursor.execute(f'SELECT * FROM users WHERE id = {uid}')",
            }
            verdict = {"finding_id": "f1", "verdict": "TRUE_POSITIVE", "cwe": "CWE-89", "cvss_estimate": 8.6}
            res = generate_patch(root, slc, verdict, MockHeuristicClient())
            self.assertTrue(res.git_apply_ok)
            self.assertTrue(res.syntax_valid)
            self.assertIsNone(res.error)
            self.assertIn("%s", res.unified_diff)
            self.assertIn("(uid,)", res.unified_diff)

            # Original file MUST remain untouched.
            self.assertIn("f'SELECT", (root / "db.py").read_text(encoding="utf-8"))

    def test_rejects_broken_python_syntax_and_workflow_tampering(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
            bad_syntax_diff = (
                "diff --git a/app.py b/app.py\n"
                "--- a/app.py\n"
                "+++ b/app.py\n"
                "@@ -1,2 +1,2 @@\n"
                " def f(x):\n"
                "-    return x + 1\n"
                "+    return (x + 1\n"
            )
            slc = {"finding_id": "f2", "rule_id": "py.demo", "path": "app.py", "line": 2, "end_line": 2, "cwe": "CWE-1", "code_slice": ""}
            verdict = {"finding_id": "f2", "verdict": "TRUE_POSITIVE"}
            r1 = generate_patch(root, slc, verdict, _StaticPatchClient(bad_syntax_diff))
            self.assertTrue(r1.git_apply_ok)
            self.assertFalse(r1.syntax_valid)
            self.assertIn("SyntaxError", r1.error or "")

            tamper_diff = (
                "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n"
                "--- a/.github/workflows/ci.yml\n"
                "+++ b/.github/workflows/ci.yml\n"
                "@@ -1 +1 @@\n-a\n+b\n"
            )
            r2 = generate_patch(root, slc, verdict, _StaticPatchClient(tamper_diff), restrict_to_finding_file=False)
            self.assertFalse(r2.git_apply_ok)
            self.assertIn("sensitive path", r2.error or "")

    def test_build_hardened_docker_cmd_flags(self):
        cmd = build_hardened_docker_cmd("/tmp/repo", image="python:3.12-slim", test_cmd="pytest -q -p no:cacheprovider")
        for flag in (
            "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--memory=512m",
            "--cpus=1.0",
            "--pids-limit=128",
        ):
            self.assertIn(flag, cmd)
        self.assertIn("65534:65534", cmd)
        self.assertTrue(any(arg.endswith(":/workspace:ro") for arg in cmd))

    def test_sandbox_verification_outcomes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "db.py").write_text(
                "def get_user(cursor, uid):\n"
                "    cursor.execute(f'SELECT * FROM users WHERE id = {uid}')\n",
                encoding="utf-8",
            )
            slc = {"finding_id": "f1", "rule_id": "py.sqli", "path": "db.py", "line": 2, "end_line": 2, "cwe": "CWE-89", "code_slice": ""}
            patch = generate_patch(root, slc, {"verdict": "TRUE_POSITIVE"}, MockHeuristicClient()).to_dict()

            # 1. Passing end-to-end
            runner_ok, calls = _fake_runner_factory(docker_ok=True, test_rc=0)
            v_ok = verify_patch(
                root, patch, runner=runner_ok, rescan_fn=lambda *a: (True, "fixed")
            )
            self.assertEqual(v_ok.status, "PASSED")
            self.assertTrue(v_ok.git_apply_ok)
            self.assertTrue(v_ok.semgrep_resolved)
            self.assertTrue(any(c[0] == "docker" and "--network=none" in c for c in calls))

            # 2. Regression failure
            runner_fail, _ = _fake_runner_factory(docker_ok=True, test_rc=1)
            v_fail = verify_patch(
                root, patch, runner=runner_fail, rescan_fn=lambda *a: (True, "fixed")
            )
            self.assertEqual(v_fail.status, "REGRESSION_FAILED")
            self.assertEqual(v_fail.exit_code, 1)

            # 3. Finding still persists on Semgrep re-scan
            v_persist = verify_patch(
                root, patch, runner=runner_ok, rescan_fn=lambda *a: (False, "still matches")
            )
            self.assertEqual(v_persist.status, "FINDING_PERSISTS")
            self.assertFalse(v_persist.semgrep_resolved)

            # 4. Docker timeout
            runner_to, _ = _fake_runner_factory(docker_ok=True, raise_timeout=True)
            v_to = verify_patch(
                root, patch, runner=runner_to, rescan_fn=lambda *a: (True, "fixed")
            )
            self.assertEqual(v_to.status, "TIMEOUT")

            # 5. Missing Docker -> explicit ERROR (never fake PASSED)
            runner_nodock, _ = _fake_runner_factory(docker_ok=False)
            v_nd = verify_patch(
                root, patch, runner=runner_nodock, rescan_fn=lambda *a: (True, "fixed")
            )
            self.assertEqual(v_nd.status, "ERROR")
            self.assertIn("docker unavailable", v_nd.logs)

    def test_patcher_and_sandbox_cli_round_trip(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "db.py").write_text(
                "def get_user(cursor, uid):\n"
                "    cursor.execute(f'SELECT * FROM users WHERE id = {uid}')\n",
                encoding="utf-8",
            )
            slices_j = root / "slices.jsonl"
            verdicts_j = root / "verdicts.jsonl"
            patches_j = root / "patches.jsonl"
            results_j = root / "results.jsonl"

            slices_j.write_text(
                json.dumps({"finding_id": "tp1", "rule_id": "py.sqli", "path": "db.py", "line": 2, "end_line": 2, "cwe": "CWE-89", "code_slice": ""}) + "\n"
                + json.dumps({"finding_id": "fp1", "rule_id": "py.sqli", "path": "db.py", "line": 2, "end_line": 2, "cwe": "CWE-89", "code_slice": ""}) + "\n",
                encoding="utf-8",
            )
            verdicts_j.write_text(
                json.dumps({"finding_id": "tp1", "verdict": "TRUE_POSITIVE", "cvss_estimate": 8.6}) + "\n"
                + json.dumps({"finding_id": "fp1", "verdict": "FALSE_POSITIVE", "cvss_estimate": 0.0}) + "\n",
                encoding="utf-8",
            )

            self.assertEqual(patcher_main([str(root), str(slices_j), str(verdicts_j), str(patches_j), "--provider", "mock"]), 0)
            patches = [json.loads(line) for line in patches_j.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(patches), 1)  # only TRUE_POSITIVE patched
            self.assertEqual(patches[0]["finding_id"], "tp1")

            self.assertEqual(sandbox_main([str(root), str(patches_j), str(results_j), "--skip-rescan"]), 0)
            res = [json.loads(line) for line in results_j.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(res), 1)
            self.assertTrue(res[0]["git_apply_ok"])


if __name__ == "__main__":
    unittest.main()
