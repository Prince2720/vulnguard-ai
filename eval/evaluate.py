"""Reproducible evaluation harness for VulnGuard-AI.

Compares predicted TRUE_POSITIVE findings (raw Semgrep OR post-triage
VulnGuard-AI output) against a labeled ground-truth CSV to measure:
- Precision, Recall, F1, False-Positive Rate
- Optional FP Suppression Yield and Recall Retention vs. a raw scanner baseline
- Optional latency mean and p95 (if ``latency_ms`` column is present)

Ground-truth CSV format (minimum columns):
    finding_id,label
    (label must be one of: TP, FP, TRUE_POSITIVE, FALSE_POSITIVE, 1, 0)

Prediction CSV format (minimum columns):
    finding_id,verdict   (verdict: TRUE_POSITIVE/FALSE_POSITIVE/NEEDS_REVIEW/TP/FP)
    If ``verdict`` is absent, every row is treated as a predicted TRUE_POSITIVE
    (useful for evaluating raw ``vulnguard.scanner`` candidate CSVs).
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

TP_TOKENS = frozenset({"TP", "TRUE_POSITIVE", "TRUE", "1", "YES"})
FP_TOKENS = frozenset({"FP", "FALSE_POSITIVE", "FALSE", "0", "NO"})


@dataclass
class EvalMetrics:
    total_labeled: int
    tp: int
    fp: int
    fn: int
    tn: int
    needs_review: int
    missing_predictions: int
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    fp_suppression_yield: Optional[float] = None
    recall_retention: Optional[float] = None
    latency_mean_ms: Optional[float] = None
    latency_p95_ms: Optional[float] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _normalize_label(raw: str) -> str:
    val = (raw or "").strip().upper()
    if val in TP_TOKENS:
        return "TP"
    if val in FP_TOKENS:
        return "FP"
    raise ValueError(f"Unrecognized ground-truth label: {raw!r}")


def _normalize_verdict(raw: str) -> str:
    val = (raw or "").strip().upper()
    if val in TP_TOKENS:
        return "TP"
    if val in FP_TOKENS:
        return "FP"
    if val in {"NEEDS_REVIEW", "REVIEW", "UNKNOWN"}:
        return "NEEDS_REVIEW"
    raise ValueError(f"Unrecognized prediction verdict: {raw!r}")


def load_ground_truth(csv_path: str | Path) -> Dict[str, str]:
    labels: Dict[str, str] = {}
    with open(csv_path, "r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            fid = row["finding_id"].strip()
            labels[fid] = _normalize_label(row["label"])
    return labels


def load_predictions(csv_path: str | Path) -> Tuple[Dict[str, str], List[float]]:
    preds: Dict[str, str] = {}
    latencies: List[float] = []
    with open(csv_path, "r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        has_verdict = reader.fieldnames is not None and "verdict" in reader.fieldnames
        has_latency = reader.fieldnames is not None and "latency_ms" in reader.fieldnames
        for row in reader:
            fid = row["finding_id"].strip()
            preds[fid] = _normalize_verdict(row["verdict"]) if has_verdict else "TP"
            if has_latency and row.get("latency_ms", "").strip():
                latencies.append(float(row["latency_ms"]))
    return preds, latencies


def _safe_div(num: float, den: float) -> float:
    return round(num / den, 4) if den > 0 else 0.0


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


def compute_metrics(
    ground_truth: Dict[str, str],
    predictions: Dict[str, str],
    latencies_ms: Optional[Sequence[float]] = None,
    baseline_predictions: Optional[Dict[str, str]] = None,
) -> EvalMetrics:
    tp = fp = fn = tn = needs_review = missing = 0
    for fid, truth in ground_truth.items():
        if fid not in predictions:
            missing += 1
            pred = "FP"
        else:
            pred = predictions[fid]

        if pred == "NEEDS_REVIEW":
            needs_review += 1
            # Treat unresolved NEEDS_REVIEW as non-suppressed alert for conservative FP tracking.
            pred = "TP"

        if truth == "TP" and pred == "TP":
            tp += 1
        elif truth == "FP" and pred == "TP":
            fp += 1
        elif truth == "TP" and pred == "FP":
            fn += 1
        elif truth == "FP" and pred == "FP":
            tn += 1

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    fpr = _safe_div(fp, tp + fp)

    fp_suppression_yield: Optional[float] = None
    recall_retention: Optional[float] = None
    if baseline_predictions is not None:
        base = compute_metrics(ground_truth, baseline_predictions)
        if base.fp > 0:
            fp_suppression_yield = round((base.fp - fp) / base.fp, 4)
        if base.tp > 0:
            recall_retention = round(tp / base.tp, 4)

    lat_mean: Optional[float] = None
    lat_p95: Optional[float] = None
    if latencies_ms:
        lat_mean = round(sum(latencies_ms) / len(latencies_ms), 2)
        lat_p95 = _percentile(latencies_ms, 95)

    return EvalMetrics(
        total_labeled=len(ground_truth),
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        needs_review=needs_review,
        missing_predictions=missing,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positive_rate=fpr,
        fp_suppression_yield=fp_suppression_yield,
        recall_retention=recall_retention,
        latency_mean_ms=lat_mean,
        latency_p95_ms=lat_p95,
    )


def format_report(metrics: EvalMetrics) -> str:
    lines = [
        f"Labeled findings     : {metrics.total_labeled}",
        f"TP / FP / FN / TN    : {metrics.tp} / {metrics.fp} / {metrics.fn} / {metrics.tn}",
        f"Precision            : {metrics.precision:.4f}",
        f"Recall               : {metrics.recall:.4f}",
        f"F1                   : {metrics.f1:.4f}",
        f"False-Positive Rate  : {metrics.false_positive_rate:.4f}",
    ]
    if metrics.needs_review:
        lines.append(f"Needs review         : {metrics.needs_review} (counted conservatively as alerts)")
    if metrics.missing_predictions:
        lines.append(f"Missing predictions  : {metrics.missing_predictions}")
    if metrics.fp_suppression_yield is not None:
        lines.append(f"FP Suppression Yield : {metrics.fp_suppression_yield:.4f}")
    if metrics.recall_retention is not None:
        lines.append(f"Recall Retention     : {metrics.recall_retention:.4f}")
    if metrics.latency_mean_ms is not None:
        lines.append(f"Latency mean / p95   : {metrics.latency_mean_ms:.2f} ms / {metrics.latency_p95_ms:.2f} ms")
    return "\n".join(lines)


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m eval.evaluate",
        description="Evaluate scanner or triage predictions against a labeled ground-truth CSV.",
    )
    p.add_argument("ground_truth_csv", help="CSV with columns: finding_id,label")
    p.add_argument("predictions_csv", help="CSV with finding_id and optional verdict/latency_ms")
    p.add_argument("--baseline", help="Optional raw scanner CSV to compute FP suppression yield")
    p.add_argument("--json", dest="json_out", help="Optional path to write metrics JSON")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    truth = load_ground_truth(args.ground_truth_csv)
    preds, latencies = load_predictions(args.predictions_csv)
    baseline_preds = load_predictions(args.baseline)[0] if args.baseline else None
    metrics = compute_metrics(truth, preds, latencies, baseline_preds)
    print(format_report(metrics))
    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(metrics.to_dict(), indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
