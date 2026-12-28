"""Single-command end-to-end orchestrator for the VulnGuard-AI pipeline.

Chains Days 1-7 in sequence with per-stage timing telemetry:
    [diff_scope] -> scanner -> slicer -> triage -> patcher -> sandbox -> [sca] -> pr_comment -> [evaluate]

Supports ``--from-candidates <jsonl/csv>`` to iterate quickly on slicing,
triage prompts, and patching without re-running Semgrep.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from eval.evaluate import compute_metrics, load_ground_truth, load_predictions
from vulnguard.diff_scope import expand_with_callers, get_changed_python_files
from vulnguard.patcher import generate_patch, write_patches_jsonl
from vulnguard.pr_comment import DEFAULT_CVSS_THRESHOLD, build_pr_report
from vulnguard.sandbox import verify_patch, write_results_jsonl
from vulnguard.sca import scan_dependencies, write_sca_csv, write_sca_jsonl
from vulnguard.scanner import scan as semgrep_scan, write_csv, write_jsonl, write_sarif
from vulnguard.slicer import RepoSlicer, load_findings_auto, write_slices_jsonl
from vulnguard.triage import (
    VerdictCache,
    build_llm_client,
    triage_batch,
    write_verdicts_csv,
    write_verdicts_jsonl,
)


def run_pipeline(
    target_dir: str | Path,
    out_dir: str | Path,
    *,
    from_candidates: Optional[str | Path] = None,
    base_ref: Optional[str] = None,
    head_ref: str = "HEAD",
    caller_hops: int = 1,
    max_slice_hops: int = 2,
    max_tokens: int = 6000,
    provider: Optional[str] = None,
    triage_model: Optional[str] = None,
    patch_model: Optional[str] = None,
    triage_mode: str = "adaptive",
    workers: int = 4,
    cache_path: Optional[str | Path] = None,
    cvss_threshold: float = DEFAULT_CVSS_THRESHOLD,
    run_sca: bool = False,
    run_sandbox: bool = False,
    skip_rescan: bool = False,
    labels_csv: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Execute the full VulnGuard-AI pipeline and return a structured summary dict."""
    target = Path(target_dir).resolve()
    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    timings_ms: Dict[str, float] = {}
    t_total_start = time.perf_counter()

    candidates_csv = out / "candidates.csv"
    candidates_jsonl = out / "candidates.jsonl"
    candidates_sarif = out / "candidates.sarif"
    slices_jsonl = out / "slices.jsonl"
    verdicts_jsonl = out / "verdicts.jsonl"
    verdicts_csv = out / "verdicts.csv"
    patches_jsonl = out / "patches.jsonl"
    sandbox_jsonl = out / "sandbox.jsonl"
    sca_jsonl = out / "sca.jsonl"
    sca_csv = out / "sca.csv"
    pr_md = out / "pr_comment.md"
    pr_json = out / "pr_payload.json"
    summary_json = out / "run_summary.json"

    # 1. Candidate discovery (or reuse saved candidates)
    include_files: Optional[List[str]] = None
    if from_candidates:
        t0 = time.perf_counter()
        findings = load_findings_auto(from_candidates)
        write_csv(findings, candidates_csv)
        write_jsonl(findings, candidates_jsonl)
        write_sarif(findings, candidates_sarif)
        timings_ms["load_candidates"] = round((time.perf_counter() - t0) * 1000.0, 2)
    else:
        if base_ref:
            t0 = time.perf_counter()
            changed = get_changed_python_files(target, base_ref=base_ref, head_ref=head_ref)
            include_files = expand_with_callers(target, changed, max_hops=caller_hops)
            timings_ms["diff_scope"] = round((time.perf_counter() - t0) * 1000.0, 2)
        t0 = time.perf_counter()
        findings = semgrep_scan(target, include_files=include_files)
        write_csv(findings, candidates_csv)
        write_jsonl(findings, candidates_jsonl)
        write_sarif(findings, candidates_sarif)
        timings_ms["scan"] = round((time.perf_counter() - t0) * 1000.0, 2)

    # 2. Context slicing
    t0 = time.perf_counter()
    slicer = RepoSlicer(target, max_hops=max_slice_hops, max_tokens=max_tokens)
    slices = slicer.slice_all(findings)
    write_slices_jsonl(slices, slices_jsonl)
    slice_dicts = [s.to_dict() for s in slices]
    timings_ms["slice"] = round((time.perf_counter() - t0) * 1000.0, 2)

    # 3. LLM triage (small/fast model tier, adaptive mode, parallel + SHA-256 cache)
    t0 = time.perf_counter()
    triage_client = build_llm_client(provider=provider, model=triage_model, role="triage")
    cache = VerdictCache(cache_path) if cache_path else None
    verdicts = triage_batch(
        slice_dicts,
        triage_client,
        mode=triage_mode,
        workers=workers,
        cache=cache,
    )
    write_verdicts_jsonl(verdicts, verdicts_jsonl)
    write_verdicts_csv(verdicts, verdicts_csv)
    verdict_dicts = [v.to_dict() for v in verdicts]
    timings_ms["triage"] = round((time.perf_counter() - t0) * 1000.0, 2)

    # 4. Patch synthesis for TRUE_POSITIVE verdicts (stronger model tier)
    t0 = time.perf_counter()
    patch_client = build_llm_client(provider=provider, model=patch_model, role="patch")
    slices_by_id = {s["finding_id"]: s for s in slice_dicts}
    patches = [
        generate_patch(target, slices_by_id[v["finding_id"]], v, patch_client)
        for v in verdict_dicts
        if v.get("verdict") == "TRUE_POSITIVE" and v["finding_id"] in slices_by_id
    ]
    write_patches_jsonl(patches, patches_jsonl)
    patch_dicts = [p.to_dict() for p in patches]
    timings_ms["patch"] = round((time.perf_counter() - t0) * 1000.0, 2)

    # 5. Optional sandbox verification
    sandbox_dicts: List[Dict[str, Any]] = []
    if run_sandbox and patch_dicts:
        t0 = time.perf_counter()
        sbx_results = [
            verify_patch(target, p, skip_rescan=skip_rescan)
            for p in patch_dicts
        ]
        write_results_jsonl(sbx_results, sandbox_jsonl)
        sandbox_dicts = [r.to_dict() for r in sbx_results]
        timings_ms["sandbox"] = round((time.perf_counter() - t0) * 1000.0, 2)

    # 6. Optional OSV.dev SCA scan
    sca_dicts: List[Dict[str, Any]] = []
    sca_error: Optional[str] = None
    if run_sca:
        t0 = time.perf_counter()
        try:
            sca_findings = scan_dependencies(target)
            write_sca_jsonl(sca_findings, sca_jsonl)
            write_sca_csv(sca_findings, sca_csv)
            sca_dicts = [f.to_dict() for f in sca_findings]
        except Exception as exc:
            sca_error = f"{type(exc).__name__}: {exc}"
        timings_ms["sca"] = round((time.perf_counter() - t0) * 1000.0, 2)

    # 7. PR comment & CVSS risk gate
    t0 = time.perf_counter()
    pr_report = build_pr_report(
        verdicts=verdict_dicts,
        slices=slice_dicts,
        patches=patch_dicts,
        sandbox_results=sandbox_dicts,
        sca_findings=sca_dicts,
        cvss_threshold=cvss_threshold,
    )
    pr_md.write_text(pr_report.markdown_body, encoding="utf-8")
    pr_json.write_text(json.dumps(pr_report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    timings_ms["pr_comment"] = round((time.perf_counter() - t0) * 1000.0, 2)

    # 8. Optional benchmark evaluation
    eval_metrics: Optional[Dict[str, Any]] = None
    if labels_csv:
        t0 = time.perf_counter()
        truth = load_ground_truth(labels_csv)
        preds, lats = load_predictions(verdicts_csv)
        base_preds, _ = load_predictions(candidates_csv)
        eval_metrics = compute_metrics(truth, preds, lats, base_preds).to_dict()
        (out / "eval_metrics.json").write_text(json.dumps(eval_metrics, indent=2), encoding="utf-8")
        timings_ms["evaluate"] = round((time.perf_counter() - t0) * 1000.0, 2)

    timings_ms["total"] = round((time.perf_counter() - t_total_start) * 1000.0, 2)

    summary: Dict[str, Any] = {
        "target_dir": str(target),
        "out_dir": str(out),
        "provider": triage_client.provider,
        "triage_model": triage_client.model,
        "patch_model": patch_client.model,
        "triage_mode": triage_mode,
        "counts": {
            "scoped_files": len(include_files) if include_files is not None else None,
            "candidates": len(findings),
            "slices_truncated": sum(1 for s in slices if s.truncated),
            "true_positives": sum(1 for v in verdicts if v.verdict == "TRUE_POSITIVE"),
            "false_positives": sum(1 for v in verdicts if v.verdict == "FALSE_POSITIVE"),
            "needs_review": sum(1 for v in verdicts if v.verdict == "NEEDS_REVIEW"),
            "second_pass_triggered": sum(1 for v in verdicts if v.second_pass_triggered),
            "cache_hits": sum(1 for v in verdicts if v.cache_hit),
            "prompt_injections_flagged": sum(1 for v in verdicts if v.prompt_injection_detected),
            "patches_generated": len(patches),
            "patches_valid": sum(1 for p in patches if p.git_apply_ok and p.syntax_valid),
            "sandbox_passed": sum(1 for r in sandbox_dicts if r.get("status") == "PASSED"),
            "sca_findings": len(sca_dicts),
            "pr_blocking": pr_report.blocking_sast_count + pr_report.blocking_sca_count,
        },
        "should_block": pr_report.should_block,
        "sca_error": sca_error,
        "stage_timings_ms": timings_ms,
        "eval_metrics": eval_metrics,
    }
    summary_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m vulnguard.pipeline",
        description="Run the full VulnGuard-AI pipeline end-to-end with timing telemetry.",
    )
    p.add_argument("target_dir", help="Target Python repository directory")
    p.add_argument("out_dir", help="Output directory for all stage artifacts and run_summary.json")
    p.add_argument("--from-candidates", help="Skip Semgrep and reuse saved candidates CSV/JSONL")
    p.add_argument("--base-ref", help="Optional git base ref for diff-scoped scanning (e.g. HEAD~1)")
    p.add_argument("--head-ref", default="HEAD", help="Git head ref (default: HEAD)")
    p.add_argument("--caller-hops", type=int, default=1, help="Caller expansion hops for diff scoping")
    p.add_argument("--provider", choices=("openai", "anthropic", "gemini", "mock"), help="LLM provider")
    p.add_argument("--triage-model", help="Override triage model (default: LLM_TRIAGE_MODEL)")
    p.add_argument("--patch-model", help="Override patch model (default: LLM_PATCH_MODEL)")
    p.add_argument("--mode", choices=("adaptive", "single", "dual"), default="adaptive", help="Triage mode")
    p.add_argument("--workers", type=int, default=4, help="Parallel triage worker threads")
    p.add_argument("--cache", help="Optional SHA-256 verdict cache JSON path")
    p.add_argument("--cvss-threshold", type=float, default=DEFAULT_CVSS_THRESHOLD, help="PR blocking CVSS gate")
    p.add_argument("--run-sca", action="store_true", help="Run OSV.dev dependency scan")
    p.add_argument("--run-sandbox", action="store_true", help="Run Docker sandbox verification on patches")
    p.add_argument("--skip-rescan", action="store_true", help="Skip Semgrep re-scan inside sandbox")
    p.add_argument("--labels", help="Optional labeled ground-truth CSV to compute eval_metrics.json")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    summary = run_pipeline(
        args.target_dir,
        args.out_dir,
        from_candidates=args.from_candidates,
        base_ref=args.base_ref,
        head_ref=args.head_ref,
        caller_hops=args.caller_hops,
        provider=args.provider,
        triage_model=args.triage_model,
        patch_model=args.patch_model,
        triage_mode=args.mode,
        workers=args.workers,
        cache_path=args.cache,
        cvss_threshold=args.cvss_threshold,
        run_sca=args.run_sca,
        run_sandbox=args.run_sandbox,
        skip_rescan=args.skip_rescan,
        labels_csv=args.labels,
    )
    c = summary["counts"]
    print(
        f"Pipeline finished in {summary['stage_timings_ms']['total']:.1f} ms "
        f"[candidates={c['candidates']}, TP={c['true_positives']}, FP={c['false_positives']}, "
        f"REVIEW={c['needs_review']}, valid_patches={c['patches_valid']}/{c['patches_generated']}, "
        f"sandbox_passed={c['sandbox_passed']}, blocking={c['pr_blocking']}]"
    )
    print(f"Summary written to {Path(summary['out_dir']) / 'run_summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
