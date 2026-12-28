"""Software Composition Analysis (SCA) checker backed by OSV.dev.

Parses Python dependency manifests (``requirements*.txt`` and ``pyproject.toml``),
queries the OSV.dev batch API for known direct vulnerabilities, extracts CVE
aliases, severity/CVSS scores, and fixed upgrade versions.

Zero third-party dependencies (uses stdlib ``tomllib`` and ``urllib.request``).
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import tomllib
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
SKIP_DIRS = frozenset({".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache"})

TransportFn = Callable[[str, Optional[Dict[str, Any]], float], Dict[str, Any]]

_REQ_PIN_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9._+-]*)"
)
_REQ_NAME_ONLY_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?")

_SEVERITY_FALLBACK_SCORES: Dict[str, float] = {
    "CRITICAL": 9.5,
    "HIGH": 7.5,
    "MODERATE": 5.0,
    "MEDIUM": 5.0,
    "LOW": 2.5,
}

SCA_CSV_FIELDS = (
    "vuln_id",
    "cve_ids",
    "package",
    "installed_version",
    "fixed_version",
    "cvss_score",
    "severity",
    "manifest_path",
    "line",
    "recommended_upgrade",
)


@dataclass
class Dependency:
    ecosystem: str
    name: str
    version: Optional[str]
    manifest_path: str
    line: int


@dataclass
class ScaFinding:
    vuln_id: str
    cve_ids: List[str] = field(default_factory=list)
    package: str = ""
    installed_version: str = ""
    fixed_version: Optional[str] = None
    cvss_score: float = 0.0
    cvss_estimated: bool = False
    severity: str = "UNKNOWN"
    manifest_path: str = ""
    line: int = 1
    summary: str = ""
    recommended_upgrade: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _strip_comment(line: str) -> str:
    return line.split("#", 1)[0].split(";", 1)[0].strip()


def parse_requirements_txt(path: Path, root: Path) -> List[Dependency]:
    """Parse pinned dependencies from a ``requirements*.txt`` file."""
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    deps: List[Dependency] = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        line = _strip_comment(raw)
        if not line or line.startswith("-"):
            continue
        m_pin = _REQ_PIN_RE.match(line)
        if m_pin:
            deps.append(Dependency("PyPI", m_pin.group(1).lower(), m_pin.group(2), rel, idx))
            continue
        m_name = _REQ_NAME_ONLY_RE.match(line)
        if m_name and "://" not in line:
            deps.append(Dependency("PyPI", m_name.group(1).lower(), None, rel, idx))
    return deps


def parse_pyproject_toml(path: Path, root: Path) -> List[Dependency]:
    """Parse PEP 621 ``[project].dependencies`` and optional dependencies."""
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, tomllib.TOMLDecodeError):
        return []

    raw_specs: List[str] = []
    project = data.get("project", {})
    if isinstance(project, dict):
        for spec in project.get("dependencies") or []:
            if isinstance(spec, str):
                raw_specs.append(spec)
        opt_deps = project.get("optional-dependencies") or {}
        if isinstance(opt_deps, dict):
            for group in opt_deps.values():
                if isinstance(group, list):
                    raw_specs.extend(s for s in group if isinstance(s, str))

    deps: List[Dependency] = []
    for spec in raw_specs:
        cleaned = _strip_comment(spec)
        if not cleaned:
            continue
        m_pin = _REQ_PIN_RE.match(cleaned)
        if m_pin:
            deps.append(Dependency("PyPI", m_pin.group(1).lower(), m_pin.group(2), rel, 1))
            continue
        m_name = _REQ_NAME_ONLY_RE.match(cleaned)
        if m_name:
            deps.append(Dependency("PyPI", m_name.group(1).lower(), None, rel, 1))
    return deps


def discover_dependencies(repo_root: str | Path) -> List[Dependency]:
    """Find and parse Python dependency manifests inside ``repo_root``."""
    root = Path(repo_root).resolve()
    deps: List[Dependency] = []
    if not root.is_dir():
        return deps

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        name_lower = path.name.lower()
        if name_lower.startswith("requirements") and name_lower.endswith(".txt"):
            deps.extend(parse_requirements_txt(path, root))
        elif name_lower == "pyproject.toml":
            deps.extend(parse_pyproject_toml(path, root))
    return deps


def _default_transport(
    url: str,
    payload: Optional[Dict[str, Any]],
    timeout: float,
) -> Dict[str, Any]:
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
    else:
        req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _extract_cvss(vuln: Dict[str, Any]) -> Tuple[float, bool, str]:
    """Extract numeric CVSS score if present, otherwise map database_specific.severity."""
    # Check numeric CVSS score if OSV/caller already includes it.
    best_score = 0.0
    for sev in vuln.get("severity") or []:
        if not isinstance(sev, dict):
            continue
        raw_score = sev.get("score")
        if isinstance(raw_score, (int, float)):
            best_score = max(best_score, float(raw_score))
        elif isinstance(raw_score, str):
            try:
                best_score = max(best_score, float(raw_score))
            except ValueError:
                pass
    if best_score > 0.0:
        level = (
            "CRITICAL" if best_score >= 9.0
            else "HIGH" if best_score >= 7.0
            else "MEDIUM" if best_score >= 4.0
            else "LOW"
        )
        return round(min(10.0, best_score), 1), False, level

    db_sev = str((vuln.get("database_specific") or {}).get("severity", "")).strip().upper()
    if db_sev in _SEVERITY_FALLBACK_SCORES:
        level = "MEDIUM" if db_sev == "MODERATE" else db_sev
        return _SEVERITY_FALLBACK_SCORES[db_sev], True, level
    return 0.0, True, "UNKNOWN"


def _extract_fixed_version(vuln: Dict[str, Any], package_name: str) -> Optional[str]:
    for aff in vuln.get("affected") or []:
        pkg = (aff.get("package") or {}).get("name", "").lower()
        if pkg and pkg != package_name.lower():
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    return str(ev["fixed"])
    return None


def scan_dependencies(
    repo_root: str | Path,
    timeout: float = 20.0,
    min_cvss: float = 0.0,
    transport: Optional[TransportFn] = None,
) -> List[ScaFinding]:
    """Query OSV.dev for pinned dependencies in ``repo_root``."""
    tx = transport or _default_transport
    all_deps = discover_dependencies(repo_root)
    pinned = [d for d in all_deps if d.version]
    if not pinned:
        return []

    batch_payload = {
        "queries": [
            {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
            for d in pinned
        ]
    }
    batch_resp = tx(OSV_BATCH_URL, batch_payload, timeout)
    results = batch_resp.get("results") or []

    vuln_cache: Dict[str, Dict[str, Any]] = {}
    findings: List[ScaFinding] = []
    seen_keys = set()

    for dep, res in zip(pinned, results):
        vulns = res.get("vulns") or []
        for stub in vulns:
            vid = str(stub.get("id", "")).strip()
            if not vid:
                continue
            key = (dep.manifest_path, dep.name, dep.version, vid)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            if vid not in vuln_cache:
                try:
                    vuln_cache[vid] = tx(f"{OSV_VULN_URL}/{vid}", None, timeout)
                except (urllib.error.URLError, TimeoutError, OSError):
                    vuln_cache[vid] = stub

            detail = vuln_cache[vid]
            aliases = [str(a) for a in (detail.get("aliases") or [])]
            cves = sorted(a for a in aliases if a.startswith("CVE-"))
            score, estimated, level = _extract_cvss(detail)
            if score < min_cvss:
                continue
            fixed = _extract_fixed_version(detail, dep.name)
            upgrade = f"{dep.name}>={fixed}" if fixed else ""
            findings.append(ScaFinding(
                vuln_id=vid,
                cve_ids=cves,
                package=dep.name,
                installed_version=dep.version or "",
                fixed_version=fixed,
                cvss_score=score,
                cvss_estimated=estimated,
                severity=level,
                manifest_path=dep.manifest_path,
                line=dep.line,
                summary=str(detail.get("summary", ""))[:240],
                recommended_upgrade=upgrade,
            ))

    findings.sort(key=lambda f: (-f.cvss_score, f.package, f.vuln_id))
    return findings


def write_sca_jsonl(findings: Sequence[ScaFinding], out_path: str | Path) -> None:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        for item in findings:
            f.write(json.dumps(item.to_dict(), ensure_ascii=False) + "\n")


def write_sca_csv(findings: Sequence[ScaFinding], out_path: str | Path) -> None:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=SCA_CSV_FIELDS)
        w.writeheader()
        for item in findings:
            w.writerow({
                "vuln_id": item.vuln_id,
                "cve_ids": "; ".join(item.cve_ids),
                "package": item.package,
                "installed_version": item.installed_version,
                "fixed_version": item.fixed_version or "",
                "cvss_score": item.cvss_score,
                "severity": item.severity,
                "manifest_path": item.manifest_path,
                "line": item.line,
                "recommended_upgrade": item.recommended_upgrade,
            })


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m vulnguard.sca",
        description="Scan Python dependency manifests against OSV.dev.",
    )
    p.add_argument("target_dir", help="Target repository directory")
    p.add_argument("out_jsonl", help="Output JSONL path for SCA findings")
    p.add_argument("--out-csv", help="Optional CSV output path")
    p.add_argument("--min-cvss", type=float, default=0.0, help="Only emit findings with CVSS >= threshold")
    p.add_argument("--timeout", type=float, default=20.0, help="Per-request HTTP timeout in seconds")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    findings = scan_dependencies(args.target_dir, timeout=args.timeout, min_cvss=args.min_cvss)
    write_sca_jsonl(findings, args.out_jsonl)
    if args.out_csv:
        write_sca_csv(findings, args.out_csv)
    high = sum(1 for f in findings if f.cvss_score >= 7.0)
    print(f"{len(findings)} SCA findings written to {args.out_jsonl} ({high} with CVSS >= 7.0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
