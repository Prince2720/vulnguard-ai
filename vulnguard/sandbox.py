"""Isolated patch verification sandbox (git apply + Semgrep re-scan + Docker).

Every patch is verified on an isolated temporary COPY of the target repo (never
mutates the original repository):
1. ``git apply --check`` and ``git apply``
2. Semgrep re-scan on the modified file(s) to confirm the target ``rule_id`` is gone
3. Repo test suite executed inside a hardened ephemeral Docker container:
   - ``--network=none`` (no outbound network)
   - ``--read-only`` root filesystem + bounded ``--tmpfs /tmp``
   - ``--user 65534:65534`` (non-root)
   - ``--cap-drop=ALL`` and ``--security-opt=no-new-privileges``
   - ``--memory=512m``, ``--cpus=1.0``, ``--pids-limit=128``
   - ``--rm`` for guaranteed teardown within the SLA timeout

Fail-safe honesty: if Docker is unavailable, returns ``status="ERROR"`` rather
than faking a ``PASSED`` verification.
"""

from __future__ import annotations

import argparse
import json
import shlex
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from vulnguard.patcher import load_jsonl, validate_diff_paths

DEFAULT_DOCKER_IMAGE = "python:3.12-slim"
DEFAULT_TEST_CMD = "pytest -q -p no:cacheprovider"
DEFAULT_TIMEOUT_SEC = 35
SKIP_COPY_DIRS = frozenset({".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".ruff_cache", "node_modules"})

CommandRunner = Callable[[Sequence[str], Optional[Path], float], subprocess.CompletedProcess[str]]
RescanFn = Callable[[Path, Sequence[str], str, float], Tuple[bool, str]]


@dataclass
class SandboxVerification:
    finding_id: str
    status: str  # PASSED | REGRESSION_FAILED | FINDING_PERSISTS | ERROR | TIMEOUT | NOT_RUN
    git_apply_ok: bool = False
    semgrep_resolved: Optional[bool] = None
    exit_code: Optional[int] = None
    duration_sec: float = 0.0
    sandbox_mode: str = "docker"
    logs: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _default_run_cmd(
    cmd: Sequence[str],
    cwd: Optional[Path],
    timeout: float,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def docker_available(runner: CommandRunner = _default_run_cmd) -> bool:
    try:
        proc = runner(["docker", "info"], None, 5.0)
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def build_hardened_docker_cmd(
    workspace_dir: str | Path,
    image: str = DEFAULT_DOCKER_IMAGE,
    test_cmd: str = DEFAULT_TEST_CMD,
    memory: str = "512m",
    cpus: str = "1.0",
    pids_limit: int = 128,
    user: str = "65534:65534",
) -> List[str]:
    """Build hardened ``docker run`` argv matching VulnGuard-AI's isolation spec."""
    ws = str(Path(workspace_dir).resolve())
    inner_args = shlex.split(test_cmd)
    return [
        "docker", "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "--user", user,
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--memory={memory}",
        f"--cpus={cpus}",
        f"--pids-limit={pids_limit}",
        "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-e", "HOME=/tmp",
        "-v", f"{ws}:/workspace:ro",
        "-w", "/workspace",
        image,
        *inner_args,
    ]


def _copy_repo_isolated(src: Path, dst: Path) -> None:
    def ignore(_dir: str, names: List[str]) -> List[str]:
        return [n for n in names if n in SKIP_COPY_DIRS]

    shutil.copytree(src, dst, ignore=ignore, dirs_exist_ok=True)


def _default_rescan_semgrep(
    repo_copy: Path,
    files_modified: Sequence[str],
    rule_id: str,
    timeout: float,
) -> Tuple[bool, str]:
    targets = [str(repo_copy / f) for f in files_modified if (repo_copy / f).is_file()]
    if not targets:
        return True, "No remaining modified files to re-scan."
    cmd = [
        "semgrep", "scan", "--json", "--quiet", "--metrics=off",
        "--config", "p/python", "--config", "p/owasp-top-ten",
        *targets,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return False, "semgrep CLI not installed; cannot confirm finding removal."
    except subprocess.TimeoutExpired:
        return False, f"semgrep re-scan timed out after {timeout}s."
    if proc.returncode not in (0, 1):
        return False, f"semgrep re-scan failed: {proc.stderr[:400]}"
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return False, f"Invalid semgrep JSON output: {exc}"

    remaining = [
        r for r in data.get("results", [])
        if not rule_id or r.get("check_id") == rule_id
    ]
    if remaining:
        return False, f"Finding still present after patch ({len(remaining)} matching result(s))."
    return True, "Confirmed finding no longer triggers Semgrep."


def verify_patch(
    repo_root: str | Path,
    patch: Dict[str, Any],
    image: str = DEFAULT_DOCKER_IMAGE,
    test_cmd: str = DEFAULT_TEST_CMD,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    skip_rescan: bool = False,
    runner: CommandRunner = _default_run_cmd,
    rescan_fn: Optional[RescanFn] = None,
) -> SandboxVerification:
    """Apply patch in an isolated copy, re-scan with Semgrep, and run tests in Docker."""
    started = time.perf_counter()
    finding_id = str(patch.get("finding_id", ""))
    rule_id = str(patch.get("rule_id", ""))
    unified_diff = str(patch.get("unified_diff", ""))
    files_modified = list(patch.get("files_modified") or [])

    if not unified_diff.strip():
        return SandboxVerification(
            finding_id=finding_id,
            status="ERROR",
            duration_sec=round(time.perf_counter() - started, 3),
            logs="Empty unified_diff.",
        )

    path_ok, path_err = validate_diff_paths(files_modified)
    if not path_ok:
        return SandboxVerification(
            finding_id=finding_id,
            status="ERROR",
            duration_sec=round(time.perf_counter() - started, 3),
            logs=path_err or "Invalid diff paths.",
        )

    src_root = Path(repo_root).resolve()
    log_parts: List[str] = []

    with tempfile.TemporaryDirectory(prefix="vulnguard_sbx_") as td:
        work_root = Path(td) / "repo"
        _copy_repo_isolated(src_root, work_root)
        patch_file = Path(td) / "fix.patch"
        patch_file.write_text(unified_diff, encoding="utf-8", newline="\n")

        # 1. git apply --check + git apply
        try:
            chk = runner(["git", "apply", "--check", "--whitespace=nowarn", str(patch_file)], work_root, 15.0)
            if chk.returncode != 0:
                return SandboxVerification(
                    finding_id=finding_id,
                    status="ERROR",
                    git_apply_ok=False,
                    exit_code=chk.returncode,
                    duration_sec=round(time.perf_counter() - started, 3),
                    logs=f"git apply --check failed: {(chk.stderr or chk.stdout)[:1000]}",
                )
            app = runner(["git", "apply", "--whitespace=nowarn", str(patch_file)], work_root, 15.0)
            if app.returncode != 0:
                return SandboxVerification(
                    finding_id=finding_id,
                    status="ERROR",
                    git_apply_ok=False,
                    exit_code=app.returncode,
                    duration_sec=round(time.perf_counter() - started, 3),
                    logs=f"git apply failed: {(app.stderr or app.stdout)[:1000]}",
                )
        except subprocess.TimeoutExpired:
            return SandboxVerification(
                finding_id=finding_id,
                status="TIMEOUT",
                duration_sec=round(time.perf_counter() - started, 3),
                logs="git apply timed out.",
            )
        except OSError as exc:
            return SandboxVerification(
                finding_id=finding_id,
                status="ERROR",
                duration_sec=round(time.perf_counter() - started, 3),
                logs=f"git apply error: {exc}",
            )

        log_parts.append("git apply: OK")

        # 2. Semgrep re-scan on modified files
        semgrep_resolved: Optional[bool] = None
        if not skip_rescan:
            fn = rescan_fn or _default_rescan_semgrep
            semgrep_resolved, rescan_msg = fn(work_root, files_modified, rule_id, timeout)
            log_parts.append(f"semgrep rescan: {rescan_msg}")
            if not semgrep_resolved:
                return SandboxVerification(
                    finding_id=finding_id,
                    status="FINDING_PERSISTS",
                    git_apply_ok=True,
                    semgrep_resolved=False,
                    duration_sec=round(time.perf_counter() - started, 3),
                    logs="\n".join(log_parts),
                )

        # 3. Hardened Docker test execution
        if not docker_available(runner):
            log_parts.append("docker unavailable: cannot execute tests safely in sandbox.")
            return SandboxVerification(
                finding_id=finding_id,
                status="ERROR",
                git_apply_ok=True,
                semgrep_resolved=semgrep_resolved,
                duration_sec=round(time.perf_counter() - started, 3),
                logs="\n".join(log_parts),
            )

        cmd = build_hardened_docker_cmd(work_root, image=image, test_cmd=test_cmd)
        try:
            proc = runner(cmd, None, timeout)
        except subprocess.TimeoutExpired:
            log_parts.append(f"docker test run timed out after {timeout}s.")
            return SandboxVerification(
                finding_id=finding_id,
                status="TIMEOUT",
                git_apply_ok=True,
                semgrep_resolved=semgrep_resolved,
                duration_sec=round(time.perf_counter() - started, 3),
                logs="\n".join(log_parts),
            )
        except OSError as exc:
            log_parts.append(f"docker run failed: {exc}")
            return SandboxVerification(
                finding_id=finding_id,
                status="ERROR",
                git_apply_ok=True,
                semgrep_resolved=semgrep_resolved,
                duration_sec=round(time.perf_counter() - started, 3),
                logs="\n".join(log_parts),
            )

        combined = "\n".join(s for s in (proc.stdout, proc.stderr) if s).strip()
        if combined:
            log_parts.append(combined[-4000:])
        status = "PASSED" if proc.returncode == 0 else "REGRESSION_FAILED"
        return SandboxVerification(
            finding_id=finding_id,
            status=status,
            git_apply_ok=True,
            semgrep_resolved=semgrep_resolved,
            exit_code=proc.returncode,
            duration_sec=round(time.perf_counter() - started, 3),
            logs="\n".join(log_parts),
        )


def write_results_jsonl(results: Sequence[SandboxVerification], out_path: str | Path) -> None:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        for r in results:
            f.write(json.dumps(r.to_dict(), ensure_ascii=False) + "\n")


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m vulnguard.sandbox",
        description="Verify patches via git apply, Semgrep re-scan, and hardened Docker tests.",
    )
    p.add_argument("target_dir", help="Target Python repository directory")
    p.add_argument("patches_jsonl", help="Patches JSONL produced by vulnguard.patcher")
    p.add_argument("out_jsonl", help="Output JSONL path for sandbox verification results")
    p.add_argument("--image", default=DEFAULT_DOCKER_IMAGE, help="Docker image for test execution")
    p.add_argument("--test-cmd", default=DEFAULT_TEST_CMD, help="Test command executed inside container")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SEC, help="Per-run timeout in seconds")
    p.add_argument("--skip-rescan", action="store_true", help="Skip Semgrep re-scan step")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    patches = load_jsonl(args.patches_jsonl)
    results = [
        verify_patch(
            args.target_dir,
            p,
            image=args.image,
            test_cmd=args.test_cmd,
            timeout=args.timeout,
            skip_rescan=args.skip_rescan,
        )
        for p in patches
    ]
    write_results_jsonl(results, args.out_jsonl)
    passed = sum(1 for r in results if r.status == "PASSED")
    print(f"{len(results)} sandbox runs written to {args.out_jsonl} ({passed} PASSED)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
