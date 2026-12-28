"""PR comment & CVSS-gated delivery formatter (optional GitHub PR poster).

Applies the risk-table threshold (default ``CVSS >= 7.0``):
- Blocking / inline PR alerts:
  - Confirmed ``TRUE_POSITIVE`` SAST findings with ``cvss_estimate >= threshold``
  - SCA vulnerabilities with ``cvss_score >= threshold``
- Non-blocking weekly summary (collapsible ``<details>``):
  - Lower-severity ``TRUE_POSITIVE`` (``< threshold``)
  - ``NEEDS_REVIEW`` items
  - Lower-severity SCA findings
- Suppressed noise:
  - ``FALSE_POSITIVE`` verdicts are counted for visibility and NEVER posted inline.

Honesty rule: patches are labeled ``VERIFIED`` only when sandbox ``status == "PASSED"``.
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

DEFAULT_CVSS_THRESHOLD = 7.0

HttpPostFn = Callable[[str, Dict[str, str], Dict[str, Any], float], Dict[str, Any]]


@dataclass
class InlineComment:
    path: str
    line: int
    body: str


@dataclass
class PrDeliveryReport:
    cvss_threshold: float
    should_block: bool
    blocking_sast_count: int
    blocking_sca_count: int
    summary_sast_count: int
    summary_sca_count: int
    suppressed_fp_count: int
    markdown_body: str
    inline_comments: List[InlineComment] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _load_jsonl(path: Optional[str | Path]) -> List[Dict[str, Any]]:
    if not path:
        return []
    p = Path(path)
    if not p.is_file():
        return []
    rows: List[Dict[str, Any]] = []
    with open(p, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _patch_badge(sandbox: Optional[Dict[str, Any]]) -> str:
    if not sandbox:
        return "NOT VERIFIED"
    status = str(sandbox.get("status", "NOT_RUN")).upper()
    if status == "PASSED":
        return "VERIFIED (sandbox tests PASSED)"
    if status == "REGRESSION_FAILED":
        return "REGRESSION FAILED (do not auto-merge)"
    if status == "FINDING_PERSISTS":
        return "FINDING PERSISTS on Semgrep re-scan"
    if status == "TIMEOUT":
        return "TIMEOUT in sandbox"
    return f"NOT VERIFIED ({status})"


def _format_inline_sast(
    verdict: Dict[str, Any],
    slc: Optional[Dict[str, Any]],
    patch: Optional[Dict[str, Any]],
    sandbox: Optional[Dict[str, Any]],
) -> str:
    cwe = verdict.get("cwe") or (slc or {}).get("cwe") or "CWE-?"
    cvss = float(verdict.get("cvss_estimate", 0.0))
    lines = [
        f"**VulnGuard-AI [BLOCKING] — {cwe} (CVSS {cvss:.1f})**",
        "",
        f"- **Auditor:** {verdict.get('auditor_rationale', '').strip() or 'Reachable untrusted flow to sink.'}",
        f"- **Defense check:** {verdict.get('defense_rationale', '').strip() or 'No neutralizing sanitizer visible.'}",
    ]
    if patch and patch.get("unified_diff"):
        lines.extend([
            f"- **Patch status:** {_patch_badge(sandbox)}",
            "",
            "<details><summary>Suggested minimal patch</summary>",
            "",
            "```diff",
            patch["unified_diff"].rstrip("\n"),
            "```",
            "</details>",
        ])
    elif verdict.get("recommended_fix"):
        lines.append(f"- **Recommended fix:** {verdict['recommended_fix']}")
    return "\n".join(lines)


def build_pr_report(
    verdicts: Sequence[Dict[str, Any]],
    slices: Sequence[Dict[str, Any]] = (),
    patches: Sequence[Dict[str, Any]] = (),
    sandbox_results: Sequence[Dict[str, Any]] = (),
    sca_findings: Sequence[Dict[str, Any]] = (),
    cvss_threshold: float = DEFAULT_CVSS_THRESHOLD,
) -> PrDeliveryReport:
    slices_by_id = {str(s["finding_id"]): s for s in slices if "finding_id" in s}
    patches_by_id = {str(p["finding_id"]): p for p in patches if "finding_id" in p}
    sandbox_by_id = {str(r["finding_id"]): r for r in sandbox_results if "finding_id" in r}

    blocking_sast: List[Dict[str, Any]] = []
    summary_sast: List[Dict[str, Any]] = []
    suppressed_fp = 0
    inline_comments: List[InlineComment] = []

    for v in verdicts:
        status = str(v.get("verdict", "")).upper()
        cvss = float(v.get("cvss_estimate", 0.0))
        if status == "FALSE_POSITIVE":
            suppressed_fp += 1
            continue
        if status == "TRUE_POSITIVE" and cvss >= cvss_threshold:
            blocking_sast.append(v)
            fid = str(v.get("finding_id", ""))
            slc = slices_by_id.get(fid)
            if slc and slc.get("path"):
                inline_comments.append(InlineComment(
                    path=str(slc["path"]),
                    line=max(1, int(slc.get("line", 1))),
                    body=_format_inline_sast(v, slc, patches_by_id.get(fid), sandbox_by_id.get(fid)),
                ))
        else:
            summary_sast.append(v)

    blocking_sca = [s for s in sca_findings if float(s.get("cvss_score", 0.0)) >= cvss_threshold]
    summary_sca = [s for s in sca_findings if float(s.get("cvss_score", 0.0)) < cvss_threshold]
    should_block = bool(blocking_sast or blocking_sca)

    gate_label = "BLOCKING" if should_block else "PASS"
    md: List[str] = [
        f"## VulnGuard-AI Security Review — `{gate_label}`",
        "",
        f"| Metric | Count |",
        f"| :--- | :---: |",
        f"| Blocking SAST (`CVSS >= {cvss_threshold:.1f}`) | {len(blocking_sast)} |",
        f"| Blocking SCA (`CVSS >= {cvss_threshold:.1f}`) | {len(blocking_sca)} |",
        f"| Non-blocking summary (low-sev / review) | {len(summary_sast) + len(summary_sca)} |",
        f"| Suppressed false positives | {suppressed_fp} |",
        "",
    ]

    if blocking_sast:
        md.append("### Blocking Code Findings")
        for v in blocking_sast:
            fid = str(v.get("finding_id", ""))
            slc = slices_by_id.get(fid)
            loc = f"`{slc['path']}:{slc['line']}`" if slc and slc.get("path") else f"`{fid}`"
            badge = _patch_badge(sandbox_by_id.get(fid)) if fid in patches_by_id else "no patch generated"
            md.append(
                f"- **{v.get('cwe') or 'CWE-?'}** (CVSS `{float(v.get('cvss_estimate', 0.0)):.1f}`) at {loc} — {badge}"
            )
            patch = patches_by_id.get(fid)
            if patch and patch.get("unified_diff"):
                md.extend([
                    "",
                    "  ```diff",
                    *[f"  {ln}" for ln in patch["unified_diff"].rstrip("\n").splitlines()],
                    "  ```",
                ])
        md.append("")

    if blocking_sca:
        md.append("### Blocking Dependency Vulnerabilities (OSV.dev)")
        for s in blocking_sca:
            cves = ", ".join(s.get("cve_ids") or []) or s.get("vuln_id", "")
            est_note = " (estimated)" if s.get("cvss_estimated") else ""
            upgrade = f" → upgrade `{s['recommended_upgrade']}`" if s.get("recommended_upgrade") else ""
            md.append(
                f"- **`{s.get('package')}=={s.get('installed_version')}`** — {cves} "
                f"(CVSS `{float(s.get('cvss_score', 0.0)):.1f}`{est_note}) in `{s.get('manifest_path')}`{upgrade}"
            )
        md.append("")

    if summary_sast or summary_sca:
        md.extend([
            "<details><summary>Non-blocking summary (low severity & needs review)</summary>",
            "",
        ])
        for v in summary_sast:
            fid = str(v.get("finding_id", ""))
            slc = slices_by_id.get(fid)
            loc = f"`{slc['path']}:{slc['line']}`" if slc and slc.get("path") else f"`{fid}`"
            md.append(
                f"- [{v.get('verdict')}] {v.get('cwe') or 'CWE-?'} "
                f"(CVSS `{float(v.get('cvss_estimate', 0.0)):.1f}`) at {loc}"
            )
        for s in summary_sca:
            md.append(
                f"- [SCA {s.get('severity', 'UNKNOWN')}] `{s.get('package')}=={s.get('installed_version')}` "
                f"`{s.get('vuln_id')}` (CVSS `{float(s.get('cvss_score', 0.0)):.1f}`)"
            )
        md.extend(["", "</details>", ""])

    if not blocking_sast and not blocking_sca and not summary_sast and not summary_sca:
        md.append("No actionable vulnerabilities found. Suppressed noise is excluded from inline comments.")
        md.append("")

    return PrDeliveryReport(
        cvss_threshold=cvss_threshold,
        should_block=should_block,
        blocking_sast_count=len(blocking_sast),
        blocking_sca_count=len(blocking_sca),
        summary_sast_count=len(summary_sast),
        summary_sca_count=len(summary_sca),
        suppressed_fp_count=suppressed_fp,
        markdown_body="\n".join(md).strip() + "\n",
        inline_comments=inline_comments,
    )


def _default_github_post(
    url: str,
    headers: Dict[str, str],
    payload: Dict[str, Any],
    timeout: float,
) -> Dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def post_github_pr_comment(
    repo: str,
    pr_number: int,
    token: str,
    body: str,
    timeout: float = 20.0,
    poster: Optional[HttpPostFn] = None,
) -> Dict[str, Any]:
    if not token:
        raise ValueError("GITHUB_TOKEN is required to post PR comments")
    url = f"https://api.github.com/repos/{repo}/issues/{pr_number}/comments"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "Content-Type": "application/json",
    }
    fn = poster or _default_github_post
    return fn(url, headers, {"body": body}, timeout)


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m vulnguard.pr_comment",
        description="Render CVSS-gated Markdown PR comment and optional GitHub payload.",
    )
    p.add_argument("verdicts_jsonl", help="Verdicts JSONL from vulnguard.triage")
    p.add_argument("out_md", help="Output Markdown comment path")
    p.add_argument("--slices", help="Optional slices JSONL from vulnguard.slicer")
    p.add_argument("--patches", help="Optional patches JSONL from vulnguard.patcher")
    p.add_argument("--sandbox", help="Optional sandbox results JSONL from vulnguard.sandbox")
    p.add_argument("--sca", help="Optional SCA JSONL from vulnguard.sca")
    p.add_argument("--out-json", help="Optional structured JSON report & inline comments path")
    p.add_argument("--cvss-threshold", type=float, default=DEFAULT_CVSS_THRESHOLD, help="Blocking CVSS threshold")
    p.add_argument("--fail-on-blocking", action="store_true", help="Exit with code 1 if blocking alerts exist")
    p.add_argument("--post-github", action="store_true", help="Post comment using GITHUB_TOKEN/GITHUB_REPOSITORY/GITHUB_PR_NUMBER")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    report = build_pr_report(
        verdicts=_load_jsonl(args.verdicts_jsonl),
        slices=_load_jsonl(args.slices),
        patches=_load_jsonl(args.patches),
        sandbox_results=_load_jsonl(args.sandbox),
        sca_findings=_load_jsonl(args.sca),
        cvss_threshold=args.cvss_threshold,
    )

    out_md = Path(args.out_md)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(report.markdown_body, encoding="utf-8")

    if args.out_json:
        out_json = Path(args.out_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")

    if args.post_github:
        token = os.environ.get("GITHUB_TOKEN", "").strip()
        repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
        pr_raw = os.environ.get("GITHUB_PR_NUMBER", "").strip()
        if not (token and repo and pr_raw):
            print("Skipping GitHub post: GITHUB_TOKEN, GITHUB_REPOSITORY, and GITHUB_PR_NUMBER must all be set.")
        else:
            post_github_pr_comment(repo, int(pr_raw), token, report.markdown_body)
            print(f"Posted PR comment to {repo}#{pr_raw}")

    print(
        f"PR comment written to {args.out_md} "
        f"(blocking={report.blocking_sast_count} SAST + {report.blocking_sca_count} SCA, "
        f"summary={report.summary_sast_count + report.summary_sca_count}, "
        f"suppressed_fp={report.suppressed_fp_count})"
    )
    return 1 if (args.fail_on_blocking and report.should_block) else 0


if __name__ == "__main__":
    raise SystemExit(main())
