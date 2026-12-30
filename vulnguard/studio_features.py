"""Extended VulnGuard-AI Studio capabilities (zero third-party dependencies).

Provides:
- SQLite persistent scan history & trend analytics (``HistoryStore``)
- Host-specific security header snippets (Nginx, Apache, Caddy, Express, Django, Vercel/Netlify)
- OWASP Top 10 / CWE / NIST SP 800-53 compliance mapping
- Multi-tone report rendering (Executive / Developer / Compliance) as Markdown,
  Shareable Slack/Email summary, JSON, and printable HTML (Save as PDF)
- Safe single-file / ZIP archive upload scanner (strict zip-slip & size guards)
- Public GitHub repo / blob quick scanner (strictly pinned to github.com / api.github.com)
- One-click GitHub Action workflow YAML generator
- SSRF-safe webhook alerting (fires only when CVSS >= threshold)
"""

from __future__ import annotations

import base64
import html
import hmac
import io
import json
import os
import re
import sqlite3
import stat
import subprocess
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from vulnguard.sca import scan_dependencies
from vulnguard.url_audit import validate_public_url

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB raw upload cap
MAX_ZIP_FILES = 80
MAX_ZIP_FILE_BYTES = 256 * 1024
MAX_ZIP_DEPTH = 10
MAX_ZIP_TOTAL_UNCOMPRESSED = 15 * 1024 * 1024  # 15 MB zip-bomb cap
ALLOWED_CODE_EXTS = frozenset({
    ".py", ".sql", ".js", ".ts", ".jsx", ".tsx", ".php", ".java", ".go", ".rb", ".txt", ".toml", ".cfg",
})

COMPLIANCE_MAP: Dict[str, Dict[str, str]] = {
    "CWE-89": {"owasp": "A03:2021 Injection", "nist": "SI-10 (Information Input Validation)"},
    "CWE-78": {"owasp": "A03:2021 Injection", "nist": "SI-10 / CM-7 (Least Functionality)"},
    "CWE-79": {"owasp": "A03:2021 Injection", "nist": "SI-10 / SC-18 (Mobile Code)"},
    "CWE-22": {"owasp": "A01:2021 Broken Access Control", "nist": "AC-3 / SI-10"},
    "CWE-502": {"owasp": "A08:2021 Software & Data Integrity", "nist": "SI-10 / SI-7"},
    "CWE-918": {"owasp": "A10:2021 SSRF", "nist": "SC-7 (Boundary Protection)"},
    "CWE-94": {"owasp": "A03:2021 Injection", "nist": "SI-10 / SI-16"},
    "CWE-798": {"owasp": "A07:2021 Auth Failures", "nist": "IA-5 (Authenticator Management)"},
    "CWE-250": {"owasp": "A01:2021 Broken Access Control", "nist": "AC-6 (Least Privilege)"},
}

GITHUB_ACTION_YAML = """name: VulnGuard-AI Security Check

on:
  pull_request:
    branches: [main, master]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  vulnguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install VulnGuard-AI dependencies
        run: pip install semgrep pydantic python-dotenv

      - name: Run diff-scoped VulnGuard-AI pipeline
        env:
          LLM_PROVIDER: gemini
          LLM_API_KEY: ${{ secrets.LLM_API_KEY }}
          LLM_TRIAGE_MODEL: gemini-2.5-flash
          LLM_PATCH_MODEL: gemini-2.5-flash
        run: |
          python -m vulnguard.pipeline . out/pr \\
            --base-ref origin/${{ github.base_ref }} \\
            --head-ref HEAD \\
            --mode adaptive \\
            --run-sca \\
            --cvss-threshold 7.0 \\
            --cache .vulnguard_cache.json

      - name: Upload SARIF report
        if: always() && hashFiles('out/pr/candidates.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: out/pr/candidates.sarif

      - name: Post PR summary comment
        if: always() && hashFiles('out/pr/pr_comment.md') != ''
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: gh pr comment ${{ github.event.pull_request.number }} --body-file out/pr/pr_comment.md
"""


def get_header_snippets() -> Dict[str, str]:
    """Return copy-paste baseline HTTP security header snippets across 6 platforms."""
    return {
        "nginx": (
            "# Nginx (inside server {} block)\n"
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
            'add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'none\'" always;\n'
            'add_header X-Content-Type-Options "nosniff" always;\n'
            'add_header X-Frame-Options "DENY" always;\n'
            'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n'
            'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;\n'
            "server_tokens off;\n"
        ),
        "apache": (
            "# Apache (.htaccess or VirtualHost, requires mod_headers)\n"
            'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"\n'
            'Header always set Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'none\'"\n'
            'Header always set X-Content-Type-Options "nosniff"\n'
            'Header always set X-Frame-Options "DENY"\n'
            'Header always set Referrer-Policy "strict-origin-when-cross-origin"\n'
            'Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"\n'
            "ServerTokens Prod\n"
            "ServerSignature Off\n"
        ),
        "caddy": (
            "# Caddyfile\n"
            "header {\n"
            '    Strict-Transport-Security "max-age=31536000; includeSubDomains"\n'
            '    Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'none\'"\n'
            '    X-Content-Type-Options "nosniff"\n'
            '    X-Frame-Options "DENY"\n'
            '    Referrer-Policy "strict-origin-when-cross-origin"\n'
            '    Permissions-Policy "geolocation=(), microphone=(), camera=()"\n'
            "    -Server\n"
            "}\n"
        ),
        "express": (
            "// Express.js (npm install helmet)\n"
            "const helmet = require('helmet');\n"
            "app.disable('x-powered-by');\n"
            "app.use(helmet({\n"
            "  contentSecurityPolicy: {\n"
            "    directives: {\n"
            "      defaultSrc: [\"'self'\"],\n"
            "      objectSrc: [\"'none'\"],\n"
            "      frameAncestors: [\"'none'\"],\n"
            "    },\n"
            "  },\n"
            "  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },\n"
            "}));\n"
        ),
        "django": (
            "# Django settings.py\n"
            "SECURE_SSL_REDIRECT = True\n"
            "SECURE_HSTS_SECONDS = 31536000\n"
            "SECURE_HSTS_INCLUDE_SUBDOMAINS = True\n"
            "SECURE_CONTENT_TYPE_NOSNIFF = True\n"
            "X_FRAME_OPTIONS = 'DENY'\n"
            "SESSION_COOKIE_SECURE = True\n"
            "SESSION_COOKIE_HTTPONLY = True\n"
            "CSRF_COOKIE_SECURE = True\n"
            "SECURE_REFERRER_POLICY = 'strict-origin-when-cross-origin'\n"
        ),
        "vercel": (
            "// vercel.json\n"
            "{\n"
            '  "headers": [{\n'
            '    "source": "/(.*)",\n'
            '    "headers": [\n'
            '      { "key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains" },\n'
            '      { "key": "Content-Security-Policy", "value": "default-src \'self\'; object-src \'none\'; frame-ancestors \'none\'" },\n'
            '      { "key": "X-Content-Type-Options", "value": "nosniff" },\n'
            '      { "key": "X-Frame-Options", "value": "DENY" },\n'
            '      { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },\n'
            '      { "key": "Permissions-Policy", "value": "geolocation=(), microphone=(), camera=()" }\n'
            "    ]\n"
            "  }]\n"
            "}\n"
        ),
    }


def get_compliance_info(cwe: str) -> Dict[str, str]:
    code = (cwe or "").split(":", 1)[0].strip().upper()
    return COMPLIANCE_MAP.get(
        code,
        {"owasp": "OWASP Top 10 Review", "nist": "NIST SP 800-53 SI-10 / RA-5"},
    )


class HistoryStore:
    """Thread-safe local SQLite store for scan history and analytics."""

    def __init__(self, db_path: str | Path = "data/studio_history.db") -> None:
        self._lock = threading.Lock()
        self._is_memory = str(db_path) == ":memory:"
        if self._is_memory:
            self._conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._db_path = None
        else:
            p = Path(db_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            self._db_path = p
            self._conn = sqlite3.connect(str(p), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    target TEXT NOT NULL,
                    language TEXT DEFAULT '',
                    verdict TEXT NOT NULL,
                    grade TEXT DEFAULT '',
                    score REAL DEFAULT 0,
                    cvss REAL DEFAULT 0,
                    cwe TEXT DEFAULT '',
                    headline TEXT DEFAULT '',
                    latency_ms REAL DEFAULT 0,
                    payload_json TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def record(
        self,
        *,
        kind: str,
        target: str,
        verdict: str,
        payload: Dict[str, Any],
        language: str = "",
        grade: str = "",
        score: float = 0.0,
        cvss: float = 0.0,
        cwe: str = "",
        headline: str = "",
        latency_ms: float = 0.0,
    ) -> int:
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO scans (created_at, kind, target, language, verdict, grade, score, cvss, cwe, headline, latency_ms, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    kind,
                    target[:160],
                    language[:32],
                    verdict,
                    grade[:4],
                    float(score),
                    float(cvss),
                    cwe[:32],
                    headline[:200],
                    float(latency_ms),
                    json.dumps(payload, ensure_ascii=False),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_recent(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, created_at, kind, target, language, verdict, grade, score, cvss, cwe, headline, latency_ms
                FROM scans ORDER BY id DESC LIMIT ?
                """,
                (max(1, min(100, int(limit))),),
            ).fetchall()
        return [dict(r) for r in rows]

    def get(self, scan_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM scans WHERE id = ?", (int(scan_id),)
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["payload"] = json.loads(d.pop("payload_json"))
        return d

    def clear(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM scans")
            self._conn.commit()

    def analytics(self) -> Dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT kind, target, verdict, cwe, cvss, score, latency_ms, created_at FROM scans ORDER BY id ASC"
            ).fetchall()

        total = len(rows)
        counts = {"TRUE_POSITIVE": 0, "FALSE_POSITIVE": 0, "NEEDS_REVIEW": 0}
        by_kind: Dict[str, int] = {}
        by_cwe: Dict[str, int] = {}
        latencies: List[float] = []
        url_trends: Dict[str, List[Dict[str, Any]]] = {}

        for r in rows:
            v = r["verdict"]
            counts[v] = counts.get(v, 0) + 1
            by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
            if r["cwe"]:
                key = r["cwe"].split(":", 1)[0].strip()
                by_cwe[key] = by_cwe.get(key, 0) + 1
            if r["latency_ms"] and r["latency_ms"] > 0:
                latencies.append(float(r["latency_ms"]))
            if r["kind"] == "url":
                url_trends.setdefault(r["target"], []).append({
                    "created_at": r["created_at"],
                    "score": r["score"],
                })

        avg_lat = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
        fp_rate = round(counts["FALSE_POSITIVE"] / total, 4) if total else 0.0
        trend_deltas = []
        for target, pts in url_trends.items():
            if len(pts) >= 2:
                trend_deltas.append({
                    "target": target,
                    "first_score": pts[0]["score"],
                    "latest_score": pts[-1]["score"],
                    "delta": round(pts[-1]["score"] - pts[0]["score"], 1),
                    "scans": len(pts),
                })

        return {
            "total_scans": total,
            "verdicts": counts,
            "by_kind": by_kind,
            "top_cwes": sorted(by_cwe.items(), key=lambda kv: -kv[1])[:6],
            "avg_latency_ms": avg_lat,
            "suppressed_share": fp_rate,
            "url_trends": trend_deltas[:5],
        }


def _verdict_label(verdict: str) -> str:
    if verdict == "TRUE_POSITIVE":
        return "REAL RISK FOUND"
    if verdict == "FALSE_POSITIVE":
        return "SAFE / FALSE ALARM"
    return "NEEDS REVIEW"


COMPLIANCE_DISCLAIMER = (
    "Disclaimer: Informational security review output only — NOT a compliance certification, "
    "formal penetration test, or legal attestation. Code submitted for AI triage is sent to "
    "the configured model provider."
)


def build_export_bundle(
    items: Sequence[Dict[str, Any]],
    tone: str = "executive",
    fmt: str = "markdown",
) -> Tuple[str, str, str]:
    """Render one or more scan results into Markdown, share text, JSON, or printable HTML.

    Returns ``(content, content_type, filename)``.
    """
    tone_key = tone if tone in {"executive", "developer", "compliance"} else "executive"
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")

    if fmt == "json":
        return (
            json.dumps(
                {
                    "generated_at": ts,
                    "tone": tone_key,
                    "disclaimer": COMPLIANCE_DISCLAIMER,
                    "items": list(items),
                },
                indent=2,
                ensure_ascii=False,
            ),
            "application/json; charset=utf-8",
            f"vulnguard-report-{stamp}.json",
        )

    if fmt == "share":
        lines = [f"VulnGuard-AI Security Summary ({ts})"]
        for it in items:
            kind = it.get("kind", "code")
            data = it.get("data") or it
            if kind == "url":
                lines.append(
                    f"- Website {data.get('final_url') or data.get('url')}: "
                    f"Grade {data.get('grade', '?')} ({data.get('score', 0)}/100, estimated) — "
                    f"{sum(1 for c in (data.get('checks') or []) if c.get('status') == 'fail')} critical gap(s)."
                )
            elif kind in {"multi", "upload", "github"}:
                sca = data.get("sca_findings") or []
                files = data.get("file_results") or []
                manifests = data.get("manifest_files") or []
                flagged_files = [f for f in files if int(f.get("signals_count", 0) or 0) > 0]
                clean_files = [f for f in files if int(f.get("signals_count", 0) or 0) == 0]
                label = data.get("source_label") or f"{kind.upper()} SCAN"
                max_cvss = max((float(s.get("cvss_score", 0.0) or 0.0) for s in sca), default=0.0)
                cvss_note = f", max CVSS {max_cvss:.1f}" if sca else ""
                lines.append(
                    f"- {label}: scanned {len(files)} code file(s) + {len(manifests)} manifest(s) "
                    f"| Flagged/Review: {len(flagged_files)} | Clean: {len(clean_files)} "
                    f"| Dependency Advisories: {len(sca)}{cvss_note}."
                )
                if manifests:
                    lines.append(f"  Manifests checked: {', '.join(str(m) for m in manifests)}")
                if sca:
                    lines.append("  Vulnerable dependencies:")
                    for s in sca[:10]:
                        ids = ", ".join(s.get("cve_ids") or []) or s.get("vuln_id", "advisory")
                        upg = f" -> {s.get('recommended_upgrade')}" if s.get("recommended_upgrade") else ""
                        lines.append(f"    * [SCA] {s.get('package')}=={s.get('installed_version')} ({ids}, CVSS {s.get('cvss_score', 0)}){upg}")
                    if len(sca) > 10:
                        lines.append(f"    * ... and {len(sca) - 10} more dependency advisory(ies)")
                if flagged_files:
                    lines.append("  Flagged / Needs Review files:")
                    for f in flagged_files:
                        sigs = "; ".join(str(x) for x in (f.get("signals") or []))
                        lines.append(f"    * [REVIEW] {f.get('path')} — {sigs}")
                if clean_files:
                    lines.append(f"  Clean / No pattern found ({len(clean_files)}):")
                    for f in clean_files[:20]:
                        lines.append(f"    * [CLEAN] {f.get('path')}")
                    if len(clean_files) > 20:
                        lines.append(f"    * ... and {len(clean_files) - 20} more clean file(s)")
            else:
                v = data.get("verdict") or {}
                s = data.get("summary") or {}
                status = _verdict_label(str(v.get("verdict", "")))
                has_cvss = float(v.get("cvss_estimate", 0.0) or 0.0) > 0
                cvss_note = f" (est. CVSS {float(v.get('cvss_estimate', 0.0)):.1f}/10)" if has_cvss else ""
                lines.append(
                    f"- {s.get('headline') or v.get('cwe') or 'Code check'}: "
                    f"{status}{cvss_note} — "
                    f"{s.get('what_to_do') or v.get('recommended_fix') or 'No action needed.'}"
                )
        lines.append(f"\nNote: {COMPLIANCE_DISCLAIMER}")
        return (
            "\n".join(lines),
            "text/plain; charset=utf-8",
            f"vulnguard-summary-{stamp}.txt",
        )

    if fmt == "html":
        sections = []
        for idx, it in enumerate(items, start=1):
            kind = it.get("kind", "code")
            data = it.get("data") or it
            if kind == "url":
                checks_html = "".join(
                    f"<tr><td>{html.escape(str(c.get('title','')))}</td>"
                    f"<td class='st-{html.escape(str(c.get('status','')))}'>{html.escape(str(c.get('status','')).upper())}</td>"
                    f"<td>{html.escape(str(c.get('severity','')))}</td>"
                    f"<td>{html.escape(str(c.get('detail','')))}<br><strong>Fix:</strong> {html.escape(str(c.get('recommendation','')))}</td></tr>"
                    for c in (data.get("checks") or [])
                )
                sections.append(
                    f"<section class='card'>"
                    f"<div class='eyebrow'>CHECK #{idx} • WEBSITE AUDIT</div>"
                    f"<h2>{html.escape(str(data.get('final_url') or data.get('url')))}</h2>"
                    f"<div class='score'>Grade <strong>{html.escape(str(data.get('grade','?')))}</strong> ({html.escape(str(data.get('score',0)))}/100) • HTTP {html.escape(str(data.get('status_code','')))}</div>"
                    f"<table><thead><tr><th>Control</th><th>Status</th><th>Severity</th><th>Details &amp; Fix</th></tr></thead><tbody>{checks_html}</tbody></table>"
                    f"</section>"
                )
            elif kind in {"multi", "upload", "github"}:
                sca = data.get("sca_findings") or []
                files = data.get("file_results") or []
                manifests = data.get("manifest_files") or []
                flagged_files = [f for f in files if int(f.get("signals_count", 0) or 0) > 0]
                clean_files = [f for f in files if int(f.get("signals_count", 0) or 0) == 0]
                label = str(data.get("source_label") or f"{kind.upper()} SCAN")

                kpi_strip = (
                    "<div style='display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:12px 0;'>"
                    f"<div style='border:1px solid #e3dfd5;border-radius:8px;padding:8px 10px;background:#faf9f6;'><div style='font-size:10px;font-weight:700;color:#64748b;text-transform:uppercase;'>Code Scanned</div><div style='font-size:18px;font-weight:800;'>{len(files)}</div></div>"
                    f"<div style='border:1px solid #fde68a;border-radius:8px;padding:8px 10px;background:#fffbeb;'><div style='font-size:10px;font-weight:700;color:#b45309;text-transform:uppercase;'>Flagged / Review</div><div style='font-size:18px;font-weight:800;color:#b45309;'>{len(flagged_files)}</div></div>"
                    f"<div style='border:1px solid #a7f3d0;border-radius:8px;padding:8px 10px;background:#ecfdf5;'><div style='font-size:10px;font-weight:700;color:#047857;text-transform:uppercase;'>Clean / Passed</div><div style='font-size:18px;font-weight:800;color:#047857;'>{len(clean_files)}</div></div>"
                    f"<div style='border:1px solid #fecaca;border-radius:8px;padding:8px 10px;background:#fef2f2;'><div style='font-size:10px;font-weight:700;color:#c81e1e;text-transform:uppercase;'>Dep Advisories</div><div style='font-size:18px;font-weight:800;color:#c81e1e;'>{len(sca)}</div></div>"
                    "</div>"
                )

                sca_rows = "".join(
                    f"<tr><td>{html.escape(str(s.get('package','')))}=={html.escape(str(s.get('installed_version','')))}</td>"
                    f"<td>{html.escape(', '.join(str(x) for x in (s.get('cve_ids') or [])) or str(s.get('vuln_id','')))}</td>"
                    f"<td class='st-{'fail' if float(s.get('cvss_score', 0) or 0) >= 7 else 'warn'}'>{html.escape(str(s.get('cvss_score', 0)))}</td>"
                    f"<td>{html.escape(str(s.get('summary','')))}<br><strong>Upgrade:</strong> {html.escape(str(s.get('recommended_upgrade') or 'Check advisory'))}</td></tr>"
                    for s in sca
                )
                sca_table = (
                    f"<h3>1. Dependency Vulnerabilities (OSV.dev) — {len(sca)}</h3>"
                    f"<table><thead><tr><th>Package</th><th>ID / CVE</th><th>CVSS</th><th>Summary &amp; Upgrade</th></tr></thead><tbody>{sca_rows}</tbody></table>"
                    if sca else "<h3>1. Dependency Vulnerabilities (OSV.dev) — 0</h3><p>No dependency advisories reported.</p>"
                )

                flagged_rows = "".join(
                    f"<tr><td>{html.escape(str(f.get('path','')))}</td>"
                    f"<td>{html.escape(str(f.get('language','')).upper())}</td>"
                    f"<td class='st-warn'>REVIEW NEEDED</td>"
                    f"<td>{html.escape(' • '.join(str(x) for x in (f.get('signals') or [])))}</td></tr>"
                    for f in flagged_files
                )
                flagged_table = (
                    f"<h3>2. Flagged / Review Needed Code Files — {len(flagged_files)}</h3>"
                    f"<table><thead><tr><th>File</th><th>Lang</th><th>Status</th><th>Signals Found</th></tr></thead><tbody>{flagged_rows}</tbody></table>"
                    if flagged_files else "<h3>2. Flagged / Review Needed Code Files — 0</h3><p>No code files triggered static risk signals.</p>"
                )

                clean_rows = "".join(
                    f"<tr><td>{html.escape(str(f.get('path','')))}</td>"
                    f"<td>{html.escape(str(f.get('language','')).upper())}</td>"
                    f"<td class='st-pass'>CLEAN</td>"
                    f"<td>No high-risk static patterns detected (lightweight check only)</td></tr>"
                    for f in clean_files
                )
                clean_table = (
                    f"<h3>3. Clean / No Pattern Found Code Files — {len(clean_files)}</h3>"
                    f"<table><thead><tr><th>File</th><th>Lang</th><th>Status</th><th>Notes</th></tr></thead><tbody>{clean_rows}</tbody></table>"
                    if clean_files else "<h3>3. Clean / No Pattern Found Code Files — 0</h3><p>None.</p>"
                )

                manifests_html = (
                    f"<h3>4. Dependency Manifests Checked (SCA) — {len(manifests)}</h3>"
                    f"<ul>{''.join(f'<li><code>{html.escape(str(m))}</code></li>' for m in manifests)}</ul>"
                    if manifests else "<h3>4. Dependency Manifests Checked (SCA) — 0</h3><p>No dependency manifests found in target.</p>"
                )

                sca_note = f" • SCA note: {html.escape(str(data.get('sca_error')))}" if data.get("sca_error") else ""
                sections.append(
                    f"<section class='card'>"
                    f"<div class='eyebrow'>CHECK #{idx} • COMPLETE PROJECT / BUNDLE REPORT</div>"
                    f"<h2>{html.escape(label)}</h2>"
                    f"<div class='meta'>{html.escape(str(data.get('scope_label') or 'Lightweight static patterns + OSV.dev SCA, no Semgrep scanner rules.'))}{sca_note}</div>"
                    f"{kpi_strip}{sca_table}{flagged_table}{clean_table}{manifests_html}"
                    f"</section>"
                )
            else:
                v = data.get("verdict") or {}
                s = data.get("summary") or {}
                comp = get_compliance_info(str(v.get("cwe", "")))
                body_text = (
                    s.get("summary") if tone_key == "executive"
                    else (v.get("auditor_rationale") or s.get("summary")) if tone_key == "developer"
                    else f"{s.get('summary')} | OWASP: {comp['owasp']} | NIST: {comp['nist']}"
                )
                patch = (data.get("patch") or {}).get("unified_diff")
                patch_html = (
                    f"<h3>Suggested Minimal Fix</h3><pre>{html.escape(str(patch))}</pre>"
                    if patch and tone_key != "executive" else ""
                )
                cvss_val = float(v.get("cvss_estimate", 0.0) or 0.0)
                conf_band = str(v.get("confidence_band") or ("High" if float(v.get("confidence", 0)) >= 0.8 else "Medium" if float(v.get("confidence", 0)) >= 0.55 else "Low"))
                cvss_html = f"est. CVSS {cvss_val:.1f}/10 • " if cvss_val > 0 else ""
                sections.append(
                    f"<section class='card'>"
                    f"<div class='eyebrow'>CHECK #{idx} • {html.escape(_verdict_label(str(v.get('verdict',''))))}</div>"
                    f"<h2>{html.escape(str(s.get('headline') or v.get('cwe') or 'Code Security Review'))}</h2>"
                    f"<div class='score'>Risk: <strong>{html.escape(str(s.get('risk_band','Low')))}</strong> ({cvss_html}Confidence: {html.escape(conf_band)} [model-reported, uncalibrated]) • {html.escape(str(data.get('language',''))).upper()}</div>"
                    f"<p>{html.escape(str(body_text or ''))}</p>"
                    f"<p><strong>Recommended Action:</strong> {html.escape(str(s.get('what_to_do') or v.get('recommended_fix') or 'No action needed.'))}</p>"
                    f"<div class='meta'>OWASP: {html.escape(comp['owasp'])} &nbsp;|&nbsp; NIST: {html.escape(comp['nist'])} &nbsp;|&nbsp; CWE: {html.escape(str(v.get('cwe') or 'N/A'))}</div>"
                    f"{patch_html}"
                    f"</section>"
                )
        doc = (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>VulnGuard-AI Security Report</title>"
            "<style>"
            "body{font-family:-apple-system,Segoe UI,Inter,Arial,sans-serif;color:#151921;background:#fff;margin:32px auto;max-width:860px;padding:0 20px;line-height:1.5;}"
            "header{display:flex;justify-content:space-between;align-items:flex-end;border-bottom:2px solid #151921;padding-bottom:14px;margin-bottom:24px;}"
            "h1{margin:0;font-size:26px;letter-spacing:-0.02em;} .sub{color:#5a6473;font-size:13px;}"
            ".card{border:1px solid #e3dfd5;border-radius:12px;padding:18px 20px;margin-bottom:18px;break-inside:avoid;}"
            ".eyebrow{font-size:11px;font-weight:800;letter-spacing:.08em;color:#1d4ed8;margin-bottom:4px;}"
            "h2{margin:0 0 6px;font-size:19px;} .score{font-size:13px;color:#334155;margin-bottom:10px;}"
            ".meta{font-size:11.5px;color:#64748b;margin-top:8px;padding-top:8px;border-top:1px solid #eef0f4;}"
            "table{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:10px;}"
            "th,td{border:1px solid #e3dfd5;padding:7px 9px;text-align:left;vertical-align:top;} th{background:#f6f4ef;}"
            ".st-pass{color:#047857;font-weight:700;} .st-fail{color:#c81e1e;font-weight:700;} .st-warn{color:#b45309;font-weight:700;}"
            "pre{background:#121721;color:#e5eaf4;padding:12px;border-radius:8px;overflow-x:auto;font-size:11.5px;}"
            ".print-bar{text-align:right;margin-bottom:16px;} button{padding:8px 14px;border-radius:8px;border:0;background:#1d4ed8;color:#fff;font-weight:700;cursor:pointer;}"
            "@media print{.print-bar{display:none;} body{margin:0;}}"
            "</style></head><body>"
            "<div class='print-bar'><button onclick='window.print()'>Print / Save as PDF</button></div>"
            f"<header><div><h1>VulnGuard-AI Security Report</h1><div class='sub'>Tone: {html.escape(tone_key.title())} &nbsp;•&nbsp; {len(items)} check(s)</div></div>"
            f"<div class='sub'>{html.escape(ts)}</div></header>"
            f"{''.join(sections)}"
            "<footer style='font-size:11px;color:#64748b;margin-top:24px;border-top:1px solid #e3dfd5;padding-top:10px;'>"
            f"Generated locally by VulnGuard-AI Security Review Studio. No API keys or raw credentials included.<br>"
            f"<strong>{html.escape(COMPLIANCE_DISCLAIMER)}</strong>"
            "</footer>"
            "</body></html>"
        )
        return doc, "text/html; charset=utf-8", f"vulnguard-report-{stamp}.html"

    # Default: Markdown
    md = [f"# VulnGuard-AI Security Report", f"", f"- **Generated:** {ts}", f"- **Tone:** {tone_key.title()}", f"- **Checks included:** {len(items)}", ""]
    for idx, it in enumerate(items, start=1):
        kind = it.get("kind", "code")
        data = it.get("data") or it
        if kind == "url":
            md.extend([
                f"## {idx}. Website Audit — {data.get('final_url') or data.get('url')}",
                f"- **Grade:** {data.get('grade', '?')} ({data.get('score', 0)}/100) | HTTP `{data.get('status_code', '')}`",
                "",
                "| Check | Status | Severity | Details |",
                "| :--- | :---: | :---: | :--- |",
            ])
            for c in data.get("checks") or []:
                md.append(f"| {c.get('title')} | {str(c.get('status','')).upper()} | {c.get('severity')} | {c.get('detail')} |")
            md.append("")
        elif kind in {"multi", "upload", "github"}:
            sca = data.get("sca_findings") or []
            files = data.get("file_results") or []
            manifests = data.get("manifest_files") or []
            flagged_files = [f for f in files if int(f.get("signals_count", 0) or 0) > 0]
            clean_files = [f for f in files if int(f.get("signals_count", 0) or 0) == 0]
            label = str(data.get("source_label") or f"{kind.upper()} SCAN")
            md.extend([
                f"## {idx}. {label}",
                f"- **Code files scanned:** {len(files)} | **Flagged / Review needed:** {len(flagged_files)} | **Clean / No pattern found:** {len(clean_files)} | **Manifests checked:** {len(manifests)} | **Dependency advisories (OSV.dev):** {len(sca)}",
            ])
            if data.get("scope_label"):
                md.append(f"- **Scope:** {data['scope_label']}")
            if data.get("sca_error"):
                md.append(f"- **SCA note:** {data['sca_error']}")
            md.extend(["", f"### 1. Dependency Vulnerabilities (OSV.dev) — {len(sca)}"])
            if sca:
                md.extend(["", "| Package | ID / CVE | CVSS | Upgrade | Summary |", "| :--- | :--- | :---: | :--- | :--- |"])
                for s in sca:
                    ids = ", ".join(str(x) for x in (s.get("cve_ids") or [])) or str(s.get("vuln_id", ""))
                    md.append(
                        f"| `{s.get('package')}=={s.get('installed_version')}` | `{ids}` | `{s.get('cvss_score', 0)}` | "
                        f"`{s.get('recommended_upgrade') or 'Check advisory'}` | {str(s.get('summary','')).replace('|', ' ')} |"
                    )
            else:
                md.append("No dependency advisories reported.")

            md.extend(["", f"### 2. Flagged / Review Needed Code Files — {len(flagged_files)}"])
            if flagged_files:
                md.extend(["", "| File | Language | Status | Signals Found |", "| :--- | :---: | :---: | :--- |"])
                for f in flagged_files:
                    sigs = "; ".join(str(x) for x in (f.get("signals") or []))
                    md.append(f"| `{f.get('path')}` | {str(f.get('language','')).upper()} | `REVIEW NEEDED` | {sigs.replace('|', ' ')} |")
            else:
                md.append("No code files triggered static risk signals.")

            md.extend(["", f"### 3. Clean / No Pattern Found Code Files — {len(clean_files)}"])
            if clean_files:
                md.extend(["", "| File | Language | Status | Notes |", "| :--- | :---: | :---: | :--- |"])
                for f in clean_files:
                    md.append(f"| `{f.get('path')}` | {str(f.get('language','')).upper()} | `CLEAN` | No high-risk static patterns detected (lightweight check only) |")
            else:
                md.append("None.")

            md.extend(["", f"### 4. Dependency Manifests Checked (SCA) — {len(manifests)}"])
            if manifests:
                for m in manifests:
                    md.append(f"- `{m}`")
            else:
                md.append("No dependency manifests found in target.")
            md.append("")
        else:
            v = data.get("verdict") or {}
            s = data.get("summary") or {}
            comp = get_compliance_info(str(v.get("cwe", "")))
            cvss_val = float(v.get("cvss_estimate", 0.0) or 0.0)
            conf_band = str(v.get("confidence_band") or ("High" if float(v.get("confidence", 0)) >= 0.8 else "Medium" if float(v.get("confidence", 0)) >= 0.55 else "Low"))
            cvss_part = f" | **Est. CVSS:** `{cvss_val:.1f}/10`" if cvss_val > 0 else ""
            md.extend([
                f"## {idx}. {s.get('headline') or v.get('cwe') or 'Code Check'}",
                f"- **Verdict:** `{_verdict_label(str(v.get('verdict', '')))}` | **Risk:** {s.get('risk_band', 'Low')}{cvss_part} | **Confidence:** `{conf_band}` (model-reported, uncalibrated)",
            ])
            if tone_key == "compliance":
                md.append(f"- **Compliance:** {comp['owasp']} | {comp['nist']} | `{v.get('cwe') or 'N/A'}`")
            md.append(f"- **Summary:** {s.get('summary') or v.get('auditor_rationale') or ''}")
            md.append(f"- **Recommended Action:** {s.get('what_to_do') or v.get('recommended_fix') or 'No action needed.'}")
            if tone_key == "developer" and v.get("defense_rationale"):
                md.append(f"- **Defense Check:** {v['defense_rationale']}")
            patch = (data.get("patch") or {}).get("unified_diff")
            if patch and tone_key != "executive":
                md.extend(["", "```diff", str(patch).rstrip("\n"), "```"])
            md.append("")
    md.append(f"> **{COMPLIANCE_DISCLAIMER}**")
    return "\n".join(md), "text/markdown; charset=utf-8", f"vulnguard-report-{stamp}.md"


def extract_uploaded_files(filename: str, content_b64: str) -> List[Tuple[str, str]]:
    """Safely decode an uploaded source file or ZIP archive (strict zip-slip guard)."""
    try:
        raw = base64.b64decode(content_b64, validate=False)
    except Exception as exc:
        raise ValueError(f"Invalid base64 upload: {exc}")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise ValueError(f"Upload exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.")

    safe_name = Path((filename or "upload.py").replace("\\", "/")).name
    if not safe_name.lower().endswith(".zip"):
        return [(safe_name, raw[:MAX_ZIP_FILE_BYTES].decode("utf-8", errors="replace"))]

    extracted: List[Tuple[str, str]] = []
    total_uncompressed = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            # Reject symlinks (Unix S_IFLNK mode bits).
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                continue
            raw_rel = info.filename.replace("\\", "/")
            if raw_rel.startswith("/") or re.match(r"^[A-Za-z]:", raw_rel):
                continue
            parts = [pt for pt in raw_rel.split("/") if pt]
            if not parts or ".." in parts or parts[0] == ".git" or len(parts) > MAX_ZIP_DEPTH:
                continue
            if info.file_size > MAX_ZIP_FILE_BYTES:
                continue
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED:
                raise ValueError("ZIP exceeds maximum total uncompressed size limit.")
            rel = "/".join(parts)
            p = Path(rel)
            if p.suffix.lower() not in ALLOWED_CODE_EXTS and not p.name.lower().startswith("requirements"):
                continue
            data = zf.read(info)[:MAX_ZIP_FILE_BYTES].decode("utf-8", errors="replace")
            extracted.append((rel, data))
            if len(extracted) >= MAX_ZIP_FILES:
                break
    if not extracted:
        raise ValueError("ZIP contained no supported code or dependency files.")
    return extracted


def scan_dependency_texts(
    files: Sequence[Tuple[str, str]],
    transport: Optional[Callable[[str, Optional[Dict[str, Any]], float], Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Write uploaded manifests to a temp dir and run OSV.dev SCA safely."""
    manifests = [
        (rel, txt) for rel, txt in files
        if Path(rel).name.lower().startswith("requirements") and rel.lower().endswith(".txt")
        or Path(rel).name.lower() == "pyproject.toml"
    ]
    if not manifests:
        return [], None
    with tempfile.TemporaryDirectory(prefix="vulnguard_sca_") as td:
        root = Path(td)
        for rel, txt in manifests:
            dst = (root / rel).resolve()
            try:
                dst.relative_to(root.resolve())
            except ValueError:
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(txt, encoding="utf-8")
        try:
            findings = scan_dependencies(root, transport=transport)
            return [f.to_dict() for f in findings], None
        except Exception as exc:
            return [], f"OSV.dev lookup unavailable: {type(exc).__name__}: {exc}"


def parse_github_url(raw_url: str) -> Dict[str, str]:
    """Parse a public ``github.com/<owner>/<repo>`` or ``/blob/<ref>/<path>`` URL."""
    url = (raw_url or "").strip()
    if "://" not in url:
        url = f"https://{url}"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or (parsed.hostname or "").lower() != "github.com":
        raise ValueError("Only public https://github.com/<owner>/<repo> URLs are supported.")
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise ValueError("GitHub URL must include owner and repository name.")
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if len(parts) >= 5 and parts[2] == "blob":
        ref = parts[3]
        file_path = "/".join(parts[4:])
        if ".." in file_path.split("/") or "\\" in file_path or ".." in ref:
            raise ValueError("Invalid path traversal sequence in GitHub URL.")
        return {"kind": "blob", "owner": owner, "repo": repo, "ref": ref, "path": file_path}
    return {"kind": "repo", "owner": owner, "repo": repo, "ref": "", "path": ""}


def safe_git_clone(raw_url: str, dest_dir: str | Path, timeout: float = 30.0) -> None:
    """Shallow-clone a public GitHub repo with hooks & submodules disabled."""
    info = parse_github_url(raw_url)
    clone_url = f"https://github.com/{info['owner']}/{info['repo']}.git"
    proc = subprocess.run(
        [
            "git",
            "-c", "core.hooksPath=/dev/null",
            "-c", "protocol.file.allow=never",
            "clone",
            "--depth", "1",
            "--single-branch",
            "--no-recurse-submodules",
            clone_url,
            str(dest_dir),
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git clone failed: {(proc.stderr or proc.stdout)[:300]}")


MAX_GITHUB_CODE_FILES = 30
_SKIP_GITHUB_DIRS = frozenset({
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".mypy_cache", ".pytest_cache",
})


def _is_safe_github_relpath(rel_path: str) -> bool:
    rel = (rel_path or "").replace("\\", "/")
    if not rel or rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        return False
    parts = [pt for pt in rel.split("/") if pt]
    if not parts or ".." in parts or len(parts) > MAX_ZIP_DEPTH:
        return False
    if any(pt in _SKIP_GITHUB_DIRS for pt in parts[:-1]):
        return False
    return True


def _is_manifest_path(rel_path: str) -> bool:
    name = Path(rel_path).name.lower()
    return (name.startswith("requirements") and name.endswith(".txt")) or name == "pyproject.toml"


def fetch_github_target(
    raw_url: str,
    timeout: float = 12.0,
    http_get: Optional[Callable[[str, float], bytes]] = None,
) -> Tuple[Dict[str, str], List[Tuple[str, str]]]:
    """Fetch public GitHub file(s) recursively (manifests + up to 30 code files, zero cloning)."""
    info = parse_github_url(raw_url)

    def _get(url: str, t: float) -> bytes:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "VulnGuard-AI-Studio/1.0", "Accept": "application/vnd.github+json"},
        )
        with urllib.request.urlopen(req, timeout=t) as resp:
            return resp.read(MAX_ZIP_FILE_BYTES)

    getter = http_get or _get
    files: List[Tuple[str, str]] = []

    if info["kind"] == "blob":
        quoted = urllib.parse.quote(info["path"], safe="/")
        raw_endpoint = f"https://raw.githubusercontent.com/{info['owner']}/{info['repo']}/{info['ref']}/{quoted}"
        text = getter(raw_endpoint, timeout).decode("utf-8", errors="replace")
        files.append((info["path"], text))
        return info, files

    manifests: List[Tuple[str, str]] = []
    primary_code: List[Tuple[str, str]] = []
    test_code: List[Tuple[str, str]] = []
    code_exts = {".py", ".sql", ".js", ".ts", ".jsx", ".tsx", ".php", ".java", ".go", ".rb"}

    # Primary strategy: recursive git tree (single API call, scans subdirectories, skips videos/binaries).
    used_tree = False
    if http_get is None:
        try:
            tree_url = f"https://api.github.com/repos/{info['owner']}/{info['repo']}/git/trees/HEAD?recursive=1"
            tree_req = urllib.request.Request(
                tree_url,
                headers={"User-Agent": "VulnGuard-AI-Studio/1.0", "Accept": "application/vnd.github+json"},
            )
            with urllib.request.urlopen(tree_req, timeout=timeout) as resp:
                tree_data = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace"))
            tree_entries = tree_data.get("tree") if isinstance(tree_data, dict) else None
            if isinstance(tree_entries, list):
                used_tree = True
                for entry in tree_entries:
                    if not isinstance(entry, dict) or entry.get("type") != "blob":
                        continue
                    rel = str(entry.get("path", ""))
                    if not _is_safe_github_relpath(rel):
                        continue
                    size = int(entry.get("size", 0) or 0)
                    if size <= 0 or size > MAX_ZIP_FILE_BYTES:
                        continue
                    quoted = urllib.parse.quote(rel, safe="/")
                    dl_url = f"https://raw.githubusercontent.com/{info['owner']}/{info['repo']}/HEAD/{quoted}"
                    if _is_manifest_path(rel):
                        manifests.append((rel, dl_url))
                    elif Path(rel).suffix.lower() in code_exts:
                        low_parts = {pt.lower() for pt in rel.split("/")[:-1]}
                        if low_parts & {"test", "tests", "spec", "examples", "docs"}:
                            test_code.append((rel, dl_url))
                        else:
                            primary_code.append((rel, dl_url))
        except Exception:
            used_tree = False

    # Fallback: top-level /contents listing (also preserves compatibility with simple mock tests).
    if not used_tree:
        api_url = f"https://api.github.com/repos/{info['owner']}/{info['repo']}/contents"
        listing = json.loads(getter(api_url, timeout).decode("utf-8", errors="replace"))
        if not isinstance(listing, list):
            raise ValueError("Unexpected GitHub repository response.")
        for entry in listing:
            if not isinstance(entry, dict) or entry.get("type") != "file":
                continue
            name = str(entry.get("name", ""))
            dl_url = str(entry.get("download_url", ""))
            if not dl_url.startswith("https://raw.githubusercontent.com/"):
                continue
            size = int(entry.get("size", 0) or 0)
            if size > MAX_ZIP_FILE_BYTES:
                continue
            if _is_manifest_path(name):
                manifests.append((name, dl_url))
            elif Path(name).suffix.lower() in code_exts:
                primary_code.append((name, dl_url))

    targets = manifests[:10] + (primary_code + test_code)[:MAX_GITHUB_CODE_FILES]
    if not targets:
        raise ValueError("No supported code or dependency files found in repository.")

    def _fetch_one(item: Tuple[str, str]) -> Optional[Tuple[str, str]]:
        rel, dl_url = item
        try:
            text = getter(dl_url, timeout).decode("utf-8", errors="replace")
            return (rel, text)
        except Exception:
            return None

    if len(targets) > 1 and http_get is None:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=6) as pool:
            for out in pool.map(_fetch_one, targets):
                if out is not None:
                    files.append(out)
    else:
        for item in targets:
            out = _fetch_one(item)
            if out is not None:
                files.append(out)

    if not files:
        raise ValueError("Could not download any supported code or dependency files from repository.")
    return info, files


def is_webhook_enabled() -> bool:
    return bool(os.environ.get("VG_WEBHOOK_SECRET", "").strip())


def send_webhook_alert(
    webhook_url: str,
    summary_text: str,
    cvss: float,
    min_cvss: float = 7.0,
    provided_secret: str = "",
    poster: Optional[Callable[[str, Dict[str, str], Dict[str, Any], float], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Send a Slack/Discord/generic JSON alert ONLY when auth secret matches and CVSS >= min_cvss."""
    expected = os.environ.get("VG_WEBHOOK_SECRET", "").strip()
    if not expected:
        raise PermissionError("Webhook disabled: set VG_WEBHOOK_SECRET in .env to enable outbound alerts.")
    if not provided_secret or not hmac.compare_digest(expected, provided_secret.strip()):
        raise PermissionError("Invalid or missing webhook secret (X-VulnGuard-Secret).")
    if cvss < min_cvss:
        return {"sent": False, "reason": f"Skipped: CVSS {cvss:.1f} is below alert threshold {min_cvss:.1f}."}
    safe_url = validate_public_url(webhook_url)
    # Compatible payload keys for Slack (`text`) and Discord (`content`).
    payload = {"text": summary_text, "content": summary_text}
    headers = {"Content-Type": "application/json", "User-Agent": "VulnGuard-AI-Webhook/1.0"}

    def _post(url: str, hdrs: Dict[str, str], body: Dict[str, Any], t: float) -> Dict[str, Any]:
        req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=hdrs, method="POST")
        with urllib.request.urlopen(req, timeout=t) as resp:
            return {"status": getattr(resp, "status", 200)}

    fn = poster or _post
    resp = fn(safe_url, headers, payload, 10.0)
    return {"sent": True, "response": resp}
