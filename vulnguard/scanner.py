"""Candidate vulnerability scanner wrapping Semgrep (OWASP/Python + taint traces).

Exports findings in:
- CSV   (human labeling & ``eval.evaluate`` baseline)
- JSONL (structured ``dataflow_trace`` preservation for ``vulnguard.slicer``)
- SARIF 2.1.0 (standard CI/GitHub Code Scanning format with ``codeFlows``)
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import subprocess
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

DEFAULT_CONFIGS = ("p/python", "p/owasp-top-ten")


@dataclass
class Finding:
    finding_id: str
    rule_id: str
    path: str
    line: int
    end_line: int
    severity: str
    cwe: str
    message: str
    dataflow_trace: str = ""  # Optional compact JSON string from Semgrep taint mode


def _relativize(path_str: str, root: Path) -> str:
    try:
        return Path(path_str).resolve().relative_to(root).as_posix()
    except (ValueError, OSError):
        return str(path_str).replace("\\", "/")


def _extract_trace_node(node: Any, root: Path) -> Optional[Dict[str, Any]]:
    """Extract a normalized location dict from a Semgrep dataflow_trace node."""
    # Semgrep represents taint_source/taint_sink as:
    # ["CliLoc", [{"path": ..., "start": {"line": .., "col": ..}}, "snippet"]]
    # or ["CliCall", [loc_pair, args, nested_node]]
    if isinstance(node, list) and len(node) == 2 and isinstance(node[0], str):
        kind, payload = node[0], node[1]
        if kind == "CliLoc" and isinstance(payload, list) and len(payload) == 2:
            loc, content = payload
            if isinstance(loc, dict):
                return {
                    "path": _relativize(loc.get("path", ""), root),
                    "line": int(loc.get("start", {}).get("line", 1)),
                    "col": int(loc.get("start", {}).get("col", 1)),
                    "content": str(content).strip()[:200],
                }
        if kind == "CliCall" and isinstance(payload, list) and len(payload) >= 1:
            return _extract_trace_node(payload[0], root)
    if isinstance(node, list) and len(node) == 2 and isinstance(node[0], dict):
        loc, content = node
        return {
            "path": _relativize(loc.get("path", ""), root),
            "line": int(loc.get("start", {}).get("line", 1)),
            "col": int(loc.get("start", {}).get("col", 1)),
            "content": str(content).strip()[:200],
        }
    return None


def parse_dataflow_trace(result: Dict[str, Any], root: Path) -> Optional[Dict[str, Any]]:
    """Parse Semgrep ``extra.dataflow_trace`` into source/intermediates/sink dict."""
    trace = result.get("extra", {}).get("dataflow_trace")
    if not isinstance(trace, dict):
        return None

    source = _extract_trace_node(trace.get("taint_source"), root)
    sink = _extract_trace_node(trace.get("taint_sink"), root)
    intermediates: List[Dict[str, Any]] = []
    for ivar in trace.get("intermediate_vars") or []:
        if not isinstance(ivar, dict):
            continue
        loc = ivar.get("location")
        if isinstance(loc, dict):
            intermediates.append({
                "path": _relativize(loc.get("path", ""), root),
                "line": int(loc.get("start", {}).get("line", 1)),
                "col": int(loc.get("start", {}).get("col", 1)),
                "content": str(ivar.get("content", "")).strip()[:200],
            })

    if not source and not sink and not intermediates:
        return None
    return {
        "source": source,
        "intermediates": intermediates,
        "sink": sink,
    }


def run_semgrep(
    target: str | Path,
    configs: Sequence[str] = DEFAULT_CONFIGS,
    timeout: int = 600,
    dataflow_traces: bool = True,
    include_files: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    root = Path(target).resolve()
    cmd = ["semgrep", "scan", "--json", "--quiet", "--metrics=off"]
    if dataflow_traces:
        cmd.append("--dataflow-traces")
    for c in configs:
        cmd += ["--config", str(c)]
    if include_files is not None:
        resolved_targets = []
        for rel in include_files:
            p = (root / rel.replace("\\", "/")).resolve()
            try:
                p.relative_to(root)
            except ValueError:
                continue
            if p.is_file():
                resolved_targets.append(str(p))
        if not resolved_targets:
            return {"results": []}
        cmd.extend(resolved_targets)
    else:
        cmd.append(str(target))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"semgrep failed: {proc.stderr[:500]}")
    return json.loads(proc.stdout)


def normalize(raw: Dict[str, Any], root: str | Path) -> List[Finding]:
    root_path = Path(root).resolve()
    out: List[Finding] = []
    for r in raw.get("results", []):
        meta = r["extra"].get("metadata", {})
        cwe = meta.get("cwe", "")
        if isinstance(cwe, list):
            cwe = "; ".join(cwe)
        rel = Path(r["path"]).resolve().relative_to(root_path).as_posix()
        key = f'{r["check_id"]}|{rel}|{r["start"]["line"]}'
        trace_obj = parse_dataflow_trace(r, root_path)
        out.append(Finding(
            finding_id=hashlib.sha1(key.encode()).hexdigest()[:12],
            rule_id=r["check_id"],
            path=rel,
            line=r["start"]["line"],
            end_line=r["end"]["line"],
            severity=r["extra"].get("severity", ""),
            cwe=cwe,
            message=r["extra"].get("message", "")[:300],
            dataflow_trace=json.dumps(trace_obj, separators=(",", ":")) if trace_obj else "",
        ))
    return out


def _sarif_level(severity: str) -> str:
    sev = (severity or "").strip().upper()
    if sev in {"ERROR", "CRITICAL", "HIGH"}:
        return "error"
    if sev in {"WARNING", "MEDIUM"}:
        return "warning"
    return "note"


def _build_code_flows(trace_json: str) -> List[Dict[str, Any]]:
    if not trace_json:
        return []
    try:
        trace = json.loads(trace_json)
    except json.JSONDecodeError:
        return []
    steps: List[Dict[str, Any]] = []
    if trace.get("source"):
        steps.append(("Taint source", trace["source"]))
    for idx, inter in enumerate(trace.get("intermediates") or [], start=1):
        steps.append((f"Propagation step {idx}", inter))
    if trace.get("sink"):
        steps.append(("Taint sink", trace["sink"]))
    if not steps:
        return []

    thread_locs = []
    for label, node in steps:
        thread_locs.append({
            "location": {
                "physicalLocation": {
                    "artifactLocation": {"uri": node["path"]},
                    "region": {
                        "startLine": max(1, int(node.get("line", 1))),
                        "startColumn": max(1, int(node.get("col", 1))),
                        "snippet": {"text": node.get("content", "")},
                    },
                },
                "message": {"text": f"{label}: {node.get('content', '')}".strip()},
            }
        })
    return [{"threadFlows": [{"locations": thread_locs}]}]


def to_sarif(findings: Sequence[Finding]) -> Dict[str, Any]:
    """Convert normalized findings into a SARIF 2.1.0 document."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        if f.rule_id not in rules_map:
            rule_entry: Dict[str, Any] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.cwe or f.rule_id},
            }
            if f.cwe:
                rule_entry["properties"] = {"cwe": f.cwe}
            rules_map[f.rule_id] = rule_entry

        entry: Dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": _sarif_level(f.severity),
            "message": {"text": f.message or f.rule_id},
            "partialFingerprints": {"vulnguardFindingId/v1": f.finding_id},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.path},
                    "region": {
                        "startLine": max(1, f.line),
                        "endLine": max(1, f.end_line),
                    },
                }
            }],
        }
        code_flows = _build_code_flows(f.dataflow_trace)
        if code_flows:
            entry["codeFlows"] = code_flows
        results.append(entry)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "VulnGuard-AI",
                    "informationUri": "https://github.com/semgrep/semgrep",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }


def scan(
    target: str | Path,
    configs: Sequence[str] = DEFAULT_CONFIGS,
    dataflow_traces: bool = True,
    include_files: Optional[Sequence[str]] = None,
) -> List[Finding]:
    return normalize(
        run_semgrep(target, configs, dataflow_traces=dataflow_traces, include_files=include_files),
        target,
    )


def write_csv(findings: Sequence[Finding], out_csv: str | Path) -> None:
    out = Path(out_csv)
    out.parent.mkdir(parents=True, exist_ok=True)
    names = [f.name for f in fields(Finding)]
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=names)
        w.writeheader()
        for x in findings:
            w.writerow(asdict(x))


def write_jsonl(findings: Sequence[Finding], out_jsonl: str | Path) -> None:
    out = Path(out_jsonl)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        for x in findings:
            f.write(json.dumps(asdict(x), ensure_ascii=False) + "\n")


def write_sarif(findings: Sequence[Finding], out_sarif: str | Path) -> None:
    out = Path(out_sarif)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(to_sarif(findings), indent=2, ensure_ascii=False), encoding="utf-8")


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m vulnguard.scanner",
        description="Run Semgrep (Python + OWASP + taint traces) and export CSV/JSONL/SARIF.",
    )
    p.add_argument("target_dir", help="Target Python repository directory")
    p.add_argument("out_csv", help="Output CSV path for candidate findings")
    p.add_argument("--out-jsonl", help="Optional JSONL output preserving structured dataflow traces")
    p.add_argument("--sarif", help="Optional SARIF 2.1.0 output path")
    p.add_argument(
        "--config",
        action="append",
        dest="configs",
        help="Semgrep config (repeatable). Defaults to p/python and p/owasp-top-ten.",
    )
    p.add_argument(
        "--no-taint-traces",
        action="store_true",
        help="Disable Semgrep --dataflow-traces flag",
    )
    p.add_argument(
        "--files-list",
        help="Optional newline-delimited repo-relative file list (from vulnguard.diff_scope)",
    )
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    configs = tuple(args.configs) if args.configs else DEFAULT_CONFIGS
    include_files: Optional[List[str]] = None
    if args.files_list:
        include_files = [
            ln.strip() for ln in Path(args.files_list).read_text(encoding="utf-8").splitlines() if ln.strip()
        ]
    found = scan(
        args.target_dir,
        configs=configs,
        dataflow_traces=not args.no_taint_traces,
        include_files=include_files,
    )
    write_csv(found, args.out_csv)
    if args.out_jsonl:
        write_jsonl(found, args.out_jsonl)
    if args.sarif:
        write_sarif(found, args.sarif)
    with_traces = sum(1 for f in found if f.dataflow_trace)
    print(f"{len(found)} candidate findings written to {args.out_csv} ({with_traces} with dataflow traces)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
