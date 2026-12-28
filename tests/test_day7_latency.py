import json
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Dict
from unittest import mock

from vulnguard.diff_scope import expand_with_callers, get_changed_python_files
from vulnguard.triage import VerdictCache, build_llm_client, triage_batch


class _CountingClient:
    provider = "counting"
    model = "tiny-v1"

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.calls = 0

    def complete_json(self, system_prompt: str, user_prompt: str) -> Dict[str, Any]:
        with self.lock:
            self.calls += 1
        return {
            "verdict": "FALSE_POSITIVE",
            "confidence": 0.91,
            "cwe": "CWE-89",
            "cvss_estimate": 0.0,
            "is_reachable": False,
            "framework_mitigation": "parameterized_sql_query",
            "auditor_rationale": "Constant query",
            "defense_rationale": "Parameterized",
            "recommended_fix": "",
        }


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(repo),
        check=True,
        capture_output=True,
        text=True,
    )


class TestDay7LatencyFeatures(unittest.TestCase):
    def test_diff_scope_changed_files_plus_direct_callers(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _git(root, "init")
            _git(root, "config", "user.email", "test@example.com")
            _git(root, "config", "user.name", "Test User")

            (root / "helpers.py").write_text("def query(uid):\n    return uid\n", encoding="utf-8")
            (root / "routes.py").write_text(
                "from helpers import query\ndef handler(uid):\n    return query(uid)\n",
                encoding="utf-8",
            )
            (root / "unrelated.py").write_text("def noop():\n    return 1\n", encoding="utf-8")
            _git(root, "add", ".")
            _git(root, "commit", "-m", "initial")

            # Modify only helpers.py
            (root / "helpers.py").write_text("def query(uid):\n    return f'{uid}'\n", encoding="utf-8")
            _git(root, "add", "helpers.py")
            _git(root, "commit", "-m", "change helper")

            changed = get_changed_python_files(root, "HEAD~1", "HEAD")
            self.assertEqual(changed, ["helpers.py"])

            scoped = expand_with_callers(root, changed, max_hops=1)
            self.assertEqual(scoped, ["helpers.py", "routes.py"])
            self.assertNotIn("unrelated.py", scoped)

    def test_parallel_batch_and_zero_retention_sha256_cache(self):
        with tempfile.TemporaryDirectory() as td:
            cache_path = Path(td) / "cache.json"
            cache = VerdictCache(cache_path)
            client = _CountingClient()
            secret_marker = "SUPER_SECRET_PROPRIETARY_CODE_LINE_123"
            slices = [
                {
                    "finding_id": f"f{i}",
                    "rule_id": "py.sqli",
                    "path": f"m{i}.py",
                    "line": 1,
                    "end_line": 1,
                    "severity": "WARNING",
                    "cwe": "CWE-89",
                    "code_slice": f"val_{i} = '{secret_marker}'",
                    "taint": {},
                }
                for i in range(6)
            ]

            r1 = triage_batch(slices, client, mode="adaptive", workers=3, cache=cache)
            self.assertEqual([r.finding_id for r in r1], [f"f{i}" for i in range(6)])
            self.assertEqual(client.calls, 6)
            self.assertTrue(all(not r.cache_hit for r in r1))

            # Verify raw source code is NEVER persisted in the cache file.
            raw_cache_text = cache_path.read_text(encoding="utf-8")
            self.assertNotIn(secret_marker, raw_cache_text)
            self.assertEqual(len(json.loads(raw_cache_text)), 6)

            # Second run with fresh cache loader: 100% cache hit, 0 LLM calls.
            cache2 = VerdictCache(cache_path)
            r2 = triage_batch(slices, client, mode="adaptive", workers=3, cache=cache2)
            self.assertEqual(client.calls, 6)
            self.assertTrue(all(r.cache_hit for r in r2))

            # Mutating 1 slice invalidates ONLY that entry.
            modified = [dict(s) for s in slices]
            modified[2]["code_slice"] = "val_2 = 'changed'"
            r3 = triage_batch(modified, client, mode="adaptive", workers=3, cache=cache2)
            self.assertEqual(client.calls, 7)
            self.assertFalse(r3[2].cache_hit)
            self.assertTrue(r3[0].cache_hit)

    def test_model_tiering_env_precedence(self):
        env = {
            "LLM_PROVIDER": "openai",
            "LLM_API_KEY": "sk-test",
            "LLM_TRIAGE_MODEL": "gpt-4o-mini",
            "LLM_PATCH_MODEL": "gpt-4o",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            triage_c = build_llm_client(role="triage")
            patch_c = build_llm_client(role="patch")
            override_c = build_llm_client(role="patch", model="custom-model")
            self.assertEqual(triage_c.model, "gpt-4o-mini")
            self.assertEqual(patch_c.model, "gpt-4o")
            self.assertEqual(override_c.model, "custom-model")


if __name__ == "__main__":
    unittest.main()
