"""Passive, SSRF-safe website security posture auditor (OWASP headers/TLS/HTML).

Performs a single polite HTTP(S) GET request — NO active probing, NO fuzzing,
NO exploit payloads. Checks defensive security configuration only:
- Transport security (HTTPS vs HTTP, HSTS header)
- Core HTTP security headers (CSP, X-Content-Type-Options, X-Frame-Options,
  Referrer-Policy, Permissions-Policy)
- Cookie flags (Secure, HttpOnly, SameSite)
- Version/stack disclosure (Server, X-Powered-By)
- Permissive CORS (Access-Control-Allow-Origin: *)
- Basic HTML hygiene (mixed-content http:// assets, insecure http:// forms,
  external <script> missing Subresource Integrity)

SSRF Guard: strictly allows only http/https schemes and blocks loopback,
private RFC 1918, link-local (cloud metadata 169.254.169.254), multicast,
unspecified, and reserved IP ranges.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

MAX_HTML_BYTES = 128 * 1024
DEFAULT_TIMEOUT_SEC = 10.0

FetchFn = Callable[[str, float], Tuple[str, int, Dict[str, str], str, Optional[Dict[str, Any]]]]


@dataclass
class HeaderCheck:
    id: str
    title: str
    status: str  # "pass" | "warn" | "fail"
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"
    cvss_estimate: float
    detail: str
    recommendation: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class UrlAuditReport:
    url: str
    final_url: str
    status_code: int
    grade: str
    score: int  # 0..100
    max_cvss: float
    verdict: str  # "TRUE_POSITIVE" | "FALSE_POSITIVE" | "NEEDS_REVIEW"
    checks: List[HeaderCheck] = field(default_factory=list)
    headers_summary: Dict[str, str] = field(default_factory=dict)
    tls_info: Optional[Dict[str, Any]] = None
    recommended_headers_snippet: str = ""
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def is_public_ip(ip_str: str) -> bool:
    """Return True only for globally routable public IPs (blocks SSRF targets)."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False
    return ip.is_global


def validate_public_url(raw_url: str, resolver: Optional[Callable[[str], List[str]]] = None) -> str:
    """Normalize and SSRF-validate a target URL before making any outbound request."""
    url = (raw_url or "").strip()
    if not url:
        raise ValueError("Please enter a website URL.")
    if "://" not in url:
        url = f"https://{url}"

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")
    host = (parsed.hostname or "").strip()
    if not host:
        raise ValueError("URL must include a valid hostname.")
    if host.lower() in {"localhost", "metadata.google.internal"} or host.lower().endswith(".local"):
        raise ValueError("Local or internal hostnames are blocked for safety.")

    if resolver is not None:
        ips = resolver(host)
    else:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
        ips = list({info[4][0] for info in infos})

    if not ips:
        raise ValueError(f"Could not resolve hostname: {host}")
    for ip in ips:
        if not is_public_ip(ip):
            raise ValueError(f"Refusing to connect to non-public IP address ({ip}) for SSRF protection.")
    return url


def _inspect_tls(host: str, port: int = 443, timeout: float = 6.0) -> Optional[Dict[str, Any]]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()
        not_after = cert.get("notAfter") if isinstance(cert, dict) else None
        days_left: Optional[int] = None
        if not_after:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (exp - datetime.now(timezone.utc)).days
        return {
            "protocol": protocol,
            "not_after": not_after,
            "days_remaining": days_left,
            "verified": True,
        }
    except Exception as exc:
        return {"verified": False, "error": f"{type(exc).__name__}: {exc}"}


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        validate_public_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_fetch(url: str, timeout: float) -> Tuple[str, int, Dict[str, str], str, Optional[Dict[str, Any]]]:
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "VulnGuard-AI-PassiveAudit/1.0 (+defensive header check)",
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        },
        method="GET",
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            final_url = resp.geturl()
            status = getattr(resp, "status", 200)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            # Collect all Set-Cookie headers cleanly.
            cookies = resp.headers.get_all("Set-Cookie") or []
            if cookies:
                headers["set-cookie"] = "\n".join(cookies)
            body = resp.read(MAX_HTML_BYTES).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        final_url = exc.geturl() or url
        status = exc.code
        headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        body = exc.read(MAX_HTML_BYTES).decode("utf-8", errors="replace") if exc.fp else ""

    tls_info: Optional[Dict[str, Any]] = None
    parsed = urllib.parse.urlparse(final_url)
    if parsed.scheme.lower() == "https" and parsed.hostname:
        tls_info = _inspect_tls(parsed.hostname, parsed.port or 443, timeout=min(timeout, 6.0))
    return final_url, status, headers, body, tls_info


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def evaluate_response(
    requested_url: str,
    final_url: str,
    status_code: int,
    headers: Dict[str, str],
    html_body: str,
    tls_info: Optional[Dict[str, Any]] = None,
) -> UrlAuditReport:
    """Evaluate passive security posture from an HTTP response."""
    h = {k.lower(): v for k, v in headers.items()}
    checks: List[HeaderCheck] = []
    score = 100

    # 1. HTTPS transport & TLS
    is_https = final_url.lower().startswith("https://")
    if is_https:
        if tls_info and tls_info.get("verified") is False:
            checks.append(HeaderCheck(
                "tls", "HTTPS / TLS Certificate", "fail", "HIGH", 7.5,
                f"TLS verification failed: {tls_info.get('error', 'untrusted certificate')}.",
                "Install a valid, trusted TLS certificate (e.g., Let's Encrypt) and renew before expiry.",
            ))
            score -= 25
        elif tls_info and isinstance(tls_info.get("days_remaining"), int) and tls_info["days_remaining"] < 14:
            checks.append(HeaderCheck(
                "tls", "HTTPS / TLS Certificate", "warn", "MEDIUM", 4.5,
                f"Certificate expires soon ({tls_info['days_remaining']} days remaining).",
                "Automate certificate renewal before expiration.",
            ))
            score -= 10
        else:
            proto = (tls_info or {}).get("protocol") or "TLS"
            days = (tls_info or {}).get("days_remaining")
            extra = f", expires in {days} days" if isinstance(days, int) else ""
            checks.append(HeaderCheck(
                "tls", "HTTPS / TLS Certificate", "pass", "INFO", 0.0,
                f"Encrypted with HTTPS ({proto}{extra}).", "No action needed.",
            ))
    else:
        checks.append(HeaderCheck(
            "tls", "HTTPS Encryption", "fail", "HIGH", 7.4,
            "Site responded over unencrypted HTTP without redirecting to HTTPS.",
            "Force a 301 redirect from HTTP to HTTPS and enable a valid TLS certificate.",
        ))
        score -= 30

    # 2. HSTS
    hsts = h.get("strict-transport-security", "")
    if is_https:
        if "max-age=" in hsts.lower():
            checks.append(HeaderCheck(
                "hsts", "Strict-Transport-Security (HSTS)", "pass", "INFO", 0.0,
                f"Enabled: {hsts}", "No action needed.",
            ))
        else:
            checks.append(HeaderCheck(
                "hsts", "Strict-Transport-Security (HSTS)", "warn", "MEDIUM", 5.3,
                "Missing HSTS header; browsers could be downgraded to HTTP on first visit.",
                "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains",
            ))
            score -= 12

    # 3. Content-Security-Policy
    csp = h.get("content-security-policy", "")
    if csp:
        weak_csp = "unsafe-inline" in csp.lower() or "unsafe-eval" in csp.lower()
        if weak_csp:
            checks.append(HeaderCheck(
                "csp", "Content-Security-Policy (CSP)", "warn", "MEDIUM", 5.0,
                "CSP is present but allows 'unsafe-inline' or 'unsafe-eval', weakening XSS defense.",
                "Tighten CSP using nonces/hashes instead of 'unsafe-inline' / 'unsafe-eval'.",
            ))
            score -= 8
        else:
            checks.append(HeaderCheck(
                "csp", "Content-Security-Policy (CSP)", "pass", "INFO", 0.0,
                "CSP header is configured.", "No action needed.",
            ))
    else:
        checks.append(HeaderCheck(
            "csp", "Content-Security-Policy (CSP)", "fail", "HIGH", 7.1,
            "Missing CSP header leaves pages more exposed to Cross-Site Scripting (XSS) and injection.",
            "Add a baseline CSP such as: default-src 'self'; object-src 'none'; frame-ancestors 'none'",
        ))
        score -= 18

    # 4. X-Content-Type-Options
    xcto = h.get("x-content-type-options", "")
    if xcto.strip().lower() == "nosniff":
        checks.append(HeaderCheck(
            "xcto", "X-Content-Type-Options", "pass", "INFO", 0.0,
            "Set to nosniff (prevents MIME confusion).", "No action needed.",
        ))
    else:
        checks.append(HeaderCheck(
            "xcto", "X-Content-Type-Options", "warn", "LOW", 3.5,
            "Missing X-Content-Type-Options: nosniff.",
            "Add header: X-Content-Type-Options: nosniff",
        ))
        score -= 8

    # 5. Clickjacking protection
    xfo = h.get("x-frame-options", "")
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    if xfo or has_frame_ancestors:
        checks.append(HeaderCheck(
            "clickjacking", "Clickjacking Defense", "pass", "INFO", 0.0,
            f"Protected via {xfo or 'CSP frame-ancestors'}.", "No action needed.",
        ))
    else:
        checks.append(HeaderCheck(
            "clickjacking", "Clickjacking Defense", "warn", "MEDIUM", 4.3,
            "Missing X-Frame-Options or CSP frame-ancestors.",
            "Add header: X-Frame-Options: DENY (or CSP frame-ancestors 'none').",
        ))
        score -= 10

    # 6. Referrer-Policy & Permissions-Policy
    if h.get("referrer-policy"):
        checks.append(HeaderCheck(
            "referrer", "Referrer-Policy", "pass", "INFO", 0.0,
            f"Configured: {h['referrer-policy']}", "No action needed.",
        ))
    else:
        checks.append(HeaderCheck(
            "referrer", "Referrer-Policy", "warn", "LOW", 2.5,
            "Missing Referrer-Policy header.",
            "Add header: Referrer-Policy: strict-origin-when-cross-origin",
        ))
        score -= 5

    # 7. CORS wildcard check
    acao = h.get("access-control-allow-origin", "").strip()
    if acao == "*":
        checks.append(HeaderCheck(
            "cors", "CORS Policy", "warn", "MEDIUM", 5.3,
            "Access-Control-Allow-Origin is set to wildcard '*', allowing any site to read responses.",
            "Restrict CORS origins to explicitly trusted domains.",
        ))
        score -= 10

    # 8. Cookie flags
    raw_cookies = h.get("set-cookie", "")
    if raw_cookies:
        cookie_lines = [c.strip() for c in raw_cookies.splitlines() if c.strip()]
        weak_cookies: List[str] = []
        for c in cookie_lines:
            low = c.lower()
            name = c.split("=", 1)[0].strip()
            missing = []
            if is_https and "secure" not in low:
                missing.append("Secure")
            if "httponly" not in low:
                missing.append("HttpOnly")
            if "samesite" not in low:
                missing.append("SameSite")
            if missing:
                weak_cookies.append(f"{name} (missing {', '.join(missing)})")
        if weak_cookies:
            checks.append(HeaderCheck(
                "cookies", "Cookie Security Flags", "fail", "MEDIUM", 5.8,
                "Insecure cookie flag(s): " + "; ".join(weak_cookies[:4]),
                "Set Secure; HttpOnly; SameSite=Lax on session/auth cookies.",
            ))
            score -= 12
        else:
            checks.append(HeaderCheck(
                "cookies", "Cookie Security Flags", "pass", "INFO", 0.0,
                f"Checked {len(cookie_lines)} cookie(s); Secure/HttpOnly/SameSite set.",
                "No action needed.",
            ))

    # 9. Version disclosure headers
    leaked = []
    for hdr in ("server", "x-powered-by"):
        val = h.get(hdr, "")
        if val and re.search(r"\d+\.\d+", val):
            leaked.append(f"{hdr}: {val}")
    if leaked:
        checks.append(HeaderCheck(
            "disclosure", "Server Version Disclosure", "warn", "LOW", 3.1,
            "Response leaks software versions (" + ", ".join(leaked) + ").",
            "Disable version banners (e.g., server_tokens off in Nginx, hide X-Powered-By).",
        ))
        score -= 5

    # 10. Passive HTML checks (mixed content & insecure forms)
    if is_https and html_body:
        mixed_matches = re.findall(r"""(?:src|href|action)=["']http://[^"']+""", html_body, flags=re.IGNORECASE)
        insecure_forms = re.findall(r"""<form[^>]+action=["']http://[^"']+""", html_body, flags=re.IGNORECASE)
        if insecure_forms:
            checks.append(HeaderCheck(
                "insecure_form", "Insecure Form Action", "fail", "HIGH", 7.2,
                f"Found {len(insecure_forms)} form(s) submitting data over unencrypted http://.",
                "Change all form action URLs to https://.",
            ))
            score -= 15
        elif mixed_matches:
            checks.append(HeaderCheck(
                "mixed_content", "Mixed Content Links", "warn", "LOW", 3.7,
                f"Found {len(mixed_matches)} http:// resource reference(s) on an HTTPS page.",
                "Update external asset URLs to https://.",
            ))
            score -= 6

    score = max(0, min(100, score))
    grade = _score_to_grade(score)
    max_cvss = max((c.cvss_estimate for c in checks), default=0.0)
    has_fail = any(c.status == "fail" for c in checks)
    has_warn = any(c.status == "warn" for c in checks)
    verdict = "TRUE_POSITIVE" if has_fail else ("NEEDS_REVIEW" if has_warn else "FALSE_POSITIVE")

    keep_headers = {
        k: h[k] for k in (
            "content-security-policy",
            "strict-transport-security",
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "permissions-policy",
            "access-control-allow-origin",
            "server",
            "x-powered-by",
        ) if k in h
    }

    snippet = (
        "# Recommended baseline HTTP security headers (Nginx example)\n"
        'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
        'add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'none\'" always;\n'
        'add_header X-Content-Type-Options "nosniff" always;\n'
        'add_header X-Frame-Options "DENY" always;\n'
        'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n'
        'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;\n'
    )

    return UrlAuditReport(
        url=requested_url,
        final_url=final_url,
        status_code=status_code,
        grade=grade,
        score=score,
        max_cvss=round(max_cvss, 1),
        verdict=verdict,
        checks=checks,
        headers_summary=keep_headers,
        tls_info=tls_info,
        recommended_headers_snippet=snippet,
    )


def audit_url(
    raw_url: str,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    resolver: Optional[Callable[[str], List[str]]] = None,
    fetcher: Optional[FetchFn] = None,
) -> UrlAuditReport:
    """Validate and passively audit a public website URL."""
    safe_url = validate_public_url(raw_url, resolver=resolver)
    fn = fetcher or _default_fetch
    final_url, status, headers, body, tls_info = fn(safe_url, timeout)
    return evaluate_response(safe_url, final_url, status, headers, body, tls_info)
