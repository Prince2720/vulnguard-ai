"""Single source of truth for VulnGuard-AI evaluation metrics and provenance.

Exact definitions:
- precision            = TP / (TP + FP)
- recall               = TP / (TP + FN)
- f1                   = 2 * P * R / (P + R)
- false_positive_rate  = FP / (FP + TN)   (NOT 1 - precision)
- false_discovery_rate = FP / (TP + FP)
- fp_suppression       = TN / (TN + FP)   (share of safe cases correctly dismissed)
- coverage             = decisive / total (share of cases not UNSURE)
- unsure_rate          = unsure / total

Reports three UNSURE handling views side by side:
- unsure_as_flagged    (conservative: treats UNSURE as alert)
- unsure_as_dismissed  (optimistic: treats UNSURE as dismissed)
- unsure_excluded      (decisive cases only)
"""

from __future__ import annotations

import hashlib
import math
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

Z_95 = 1.959963984540054

# Fixed deterministic CVSS estimates by CWE (always labeled "estimated" in UI/exports).
# Replaces model-invented CVSS numbers.
ESTIMATED_CVSS_BY_CWE: Dict[str, Tuple[float, str]] = {
    "CWE-78": (9.8, "Critical"),
    "CWE-94": (9.8, "Critical"),
    "CWE-502": (9.8, "Critical"),
    "CWE-89": (8.8, "High"),
    "CWE-918": (8.6, "High"),
    "CWE-22": (7.5, "High"),
    "CWE-798": (7.5, "High"),
    "CWE-79": (6.1, "Medium"),
    "CWE-250": (6.5, "Medium"),
    "CWE-200": (5.3, "Medium"),
}


def estimated_cvss_for_cwe(cwe: str, has_finding: bool = True) -> Dict[str, Any]:
    """Return fixed estimated CVSS and severity band for a CWE."""
    if not has_finding:
        return {"score": None, "band": "None", "source": "no_finding", "estimated": True}
    code = (cwe or "").split(":", 1)[0].split(";", 1)[0].strip().upper()
    if code in ESTIMATED_CVSS_BY_CWE:
        score, band = ESTIMATED_CVSS_BY_CWE[code]
        return {"score": score, "band": band, "source": f"fixed_map:{code}", "estimated": True}
    return {"score": 5.0, "band": "Medium", "source": "fixed_map:default", "estimated": True}


def _safe_div(num: float, den: float) -> float:
    return round(num / den, 4) if den > 0 else 0.0


def wilson_ci(successes: int, total: int, z: float = Z_95) -> Dict[str, Any]:
    """Compute Wilson score confidence interval (95% by default)."""
    if total <= 0:
        return {"low": 0.0, "high": 0.0, "n": 0}
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return {
        "low": round(max(0.0, center - margin), 4),
        "high": round(min(1.0, center + margin), 4),
        "n": int(total),
    }


def normalize_truth(raw: str) -> str:
    v = (raw or "").strip().upper()
    if v in {"TP", "TRUE_POSITIVE", "TRUE", "1", "YES"}:
        return "TP"
    if v in {"FP", "FALSE_POSITIVE", "FALSE", "0", "NO"}:
        return "FP"
    raise ValueError(f"Unrecognized ground-truth label: {raw!r}")


def normalize_prediction(raw: str) -> str:
    v = (raw or "").strip().upper()
    if v in {"TP", "TRUE_POSITIVE", "TRUE", "1", "YES"}:
        return "TP"
    if v in {"FP", "FALSE_POSITIVE", "FALSE", "0", "NO"}:
        return "FP"
    if v in {"NEEDS_REVIEW", "UNSURE", "REVIEW", "UNKNOWN", ""}:
        return "UNSURE"
    raise ValueError(f"Unrecognized prediction verdict: {raw!r}")


def compute_view(
    ground_truth: Dict[str, str],
    predictions: Dict[str, str],
    unsure_policy: str = "flagged",
) -> Dict[str, Any]:
    """Compute exact confusion-matrix metrics for one UNSURE policy."""
    if unsure_policy not in {"flagged", "dismissed", "excluded"}:
        raise ValueError(f"Unsupported unsure_policy: {unsure_policy!r}")

    tp = fp = tn = fn = unsure = missing = 0
    for fid, raw_truth in ground_truth.items():
        truth = normalize_truth(raw_truth)
        if fid not in predictions:
            missing += 1
            pred = "UNSURE"
        else:
            pred = normalize_prediction(predictions[fid])

        if pred == "UNSURE":
            unsure += 1
            if unsure_policy == "excluded":
                continue
            pred = "TP" if unsure_policy == "flagged" else "FP"

        if truth == "TP" and pred == "TP":
            tp += 1
        elif truth == "FP" and pred == "TP":
            fp += 1
        elif truth == "TP" and pred == "FP":
            fn += 1
        elif truth == "FP" and pred == "FP":
            tn += 1

    total = len(ground_truth)
    decisive = total - unsure
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2.0 * precision * recall, precision + recall)
    fpr = _safe_div(fp, fp + tn)
    fdr = _safe_div(fp, tp + fp)
    fp_supp = _safe_div(tn, tn + fp)
    coverage = _safe_div(decisive, total)
    unsure_rate = _safe_div(unsure, total)

    return {
        "policy": unsure_policy,
        "n": total,
        "decisive": decisive,
        "missing": missing,
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "unsure": unsure},
        "precision": precision,
        "precision_ci": wilson_ci(tp, tp + fp),
        "recall": recall,
        "recall_ci": wilson_ci(tp, tp + fn),
        "f1": f1,
        "false_positive_rate": fpr,
        "false_positive_rate_ci": wilson_ci(fp, fp + tn),
        "false_discovery_rate": fdr,
        "fp_suppression": fp_supp,
        "fp_suppression_ci": wilson_ci(tn, tn + fp),
        "coverage": coverage,
        "unsure_rate": unsure_rate,
    }


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(float(ordered[idx]), 2)


def compute_latency_stats(latencies_ms: Optional[Sequence[float]]) -> Dict[str, Any]:
    vals = [float(x) for x in (latencies_ms or []) if x is not None and float(x) >= 0.0]
    if not vals:
        return {"n": 0, "mean_ms": 0.0, "median_ms": 0.0, "p95_ms": 0.0}
    ordered = sorted(vals)
    mid = len(ordered) // 2
    median = (
        ordered[mid] if len(ordered) % 2 == 1
        else (ordered[mid - 1] + ordered[mid]) / 2.0
    )
    return {
        "n": len(vals),
        "mean_ms": round(sum(vals) / len(vals), 2),
        "median_ms": round(median, 2),
        "p95_ms": _percentile(vals, 95),
    }


def compute_all_views(
    ground_truth: Dict[str, str],
    predictions: Dict[str, str],
    latencies_ms: Optional[Sequence[float]] = None,
) -> Dict[str, Any]:
    """Compute metrics across all three UNSURE policies plus latency stats."""
    flagged = compute_view(ground_truth, predictions, "flagged")
    dismissed = compute_view(ground_truth, predictions, "dismissed")
    excluded = compute_view(ground_truth, predictions, "excluded")
    return {
        "n": flagged["n"],
        "decisive": flagged["decisive"],
        "missing": flagged["missing"],
        "coverage": flagged["coverage"],
        "unsure_rate": flagged["unsure_rate"],
        "counts": flagged["confusion"],
        "views": {
            "unsure_as_flagged": flagged,
            "unsure_as_dismissed": dismissed,
            "unsure_excluded": excluded,
        },
        # Top-level summary uses the conservative "unsure_as_flagged" view.
        "precision": flagged["precision"],
        "precision_ci": flagged["precision_ci"],
        "recall": flagged["recall"],
        "recall_ci": flagged["recall_ci"],
        "f1": flagged["f1"],
        "false_positive_rate": flagged["false_positive_rate"],
        "false_positive_rate_ci": flagged["false_positive_rate_ci"],
        "false_discovery_rate": flagged["false_discovery_rate"],
        "fp_suppression": flagged["fp_suppression"],
        "fp_suppression_ci": flagged["fp_suppression_ci"],
        "latency": compute_latency_stats(latencies_ms),
    }


def compute_reason_code_breakdown(rows: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for r in rows:
        code = str(r.get("reason_code") or "UNKNOWN")
        counts[code] = counts.get(code, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def get_git_commit() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=5,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except Exception:
        pass
    return "unknown"


def compute_ruleset_hash(items: Sequence[str]) -> str:
    h = hashlib.sha256()
    for item in items:
        h.update(str(item).encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()[:16]


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
