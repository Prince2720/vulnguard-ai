"""Diff-scoped target selection: changed Python files plus direct callers.

Speeds up PR scans dramatically by narrowing Semgrep to files modified between
``base_ref`` and ``head_ref`` plus cross-file callers of functions defined in
those changed files (using ``vulnguard.slicer.RepoSlicer``).
"""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path
from typing import List, Optional, Sequence, Set

from vulnguard.slicer import RepoSlicer


def get_changed_python_files(
    repo_root: str | Path,
    base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
    timeout: float = 30.0,
) -> List[str]:
    """Return repo-relative POSIX paths of changed ``.py`` files that still exist."""
    root = Path(repo_root).resolve()
    proc = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACMR", base_ref, head_ref],
        cwd=str(root),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git diff failed: {(proc.stderr or proc.stdout)[:400]}")

    changed: List[str] = []
    for raw in proc.stdout.splitlines():
        rel = raw.strip().replace("\\", "/")
        if not rel.endswith(".py"):
            continue
        if (root / rel).is_file():
            changed.append(rel)
    return sorted(set(changed))


def expand_with_callers(
    repo_root: str | Path,
    changed_files: Sequence[str],
    max_hops: int = 1,
) -> List[str]:
    """Expand ``changed_files`` with files containing callers of their symbols."""
    root = Path(repo_root).resolve()
    norm_changed: Set[str] = set()
    for rel in changed_files:
        p = (root / rel.replace("\\", "/")).resolve()
        try:
            norm_changed.add(p.relative_to(root).as_posix())
        except ValueError:
            continue

    if not norm_changed:
        return []

    if max_hops <= 0:
        return sorted(norm_changed)

    slicer = RepoSlicer(root)
    slicer._index_repo()

    visited_files: Set[str] = set(norm_changed)
    frontier: Set[str] = set(norm_changed)

    for _ in range(max_hops):
        next_frontier: Set[str] = set()
        for rel in sorted(frontier):
            pfile = slicer._files.get(rel)
            if pfile is None:
                continue
            for sym in pfile.symbols:
                for caller in slicer._resolve_callers(sym):
                    if caller.path not in visited_files:
                        visited_files.add(caller.path)
                        next_frontier.add(caller.path)
        if not next_frontier:
            break
        frontier = next_frontier

    return sorted(visited_files)


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m vulnguard.diff_scope",
        description="List changed Python files and their direct callers for fast PR scanning.",
    )
    p.add_argument("target_dir", help="Target git repository root")
    p.add_argument("--base", default="HEAD~1", help="Base git ref (default: HEAD~1)")
    p.add_argument("--head", default="HEAD", help="Head git ref (default: HEAD)")
    p.add_argument("--hops", type=int, default=1, help="Caller expansion hops (default: 1)")
    p.add_argument("--out-files", help="Optional text file to write scoped paths (one per line)")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    changed = get_changed_python_files(args.target_dir, base_ref=args.base, head_ref=args.head)
    scoped = expand_with_callers(args.target_dir, changed, max_hops=args.hops)
    if args.out_files:
        out = Path(args.out_files)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("\n".join(scoped) + ("\n" if scoped else ""), encoding="utf-8")
    else:
        for rel in scoped:
            print(rel)
    print(f"Scoped {len(changed)} changed file(s) -> {len(scoped)} file(s) with callers (hops={args.hops})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
