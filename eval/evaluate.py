"""Reproducible evaluation harness for VulnGuard-AI.

Delegates all calculations to ``vulnguard.metrics`` (single source of truth):
- precision            = TP / (TP + FP)
- recall               = TP / (TP + FN)
- f1                   = 2 * P * R / (P + R)
- false_positive_rate  = FP / (FP + TN)   (NOT 1 - precision)
- false_discovery_rate = FP / (TP + FP)
- fp_suppression       = TN / (TN + FP)
- coverage             = decisive / total
- Three UNSURE views: flagged, dismissed, excluded
- Wilson 95% confidence intervals
"""

from __future__ import annotations

import argparse
import csv
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from vulnguard.metrics import (
    compute_all_views,
    normalize_prediction,
    normalize_truth,
)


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
    false_discovery_rate: float
    fp_suppression: float
    fp_suppression_yield: Optional[float]
    recall_retention: Optional[float]
    coverage: float
    unsure_rate: float
    precision_ci: Dict[str, Any] = field(default_factory=dict)
    recall_ci: Dict[str, Any] = field(default_factory=dict)
    false_positive_rate_ci: Dict[str, Any] = field(default_factory=dict)
    fp_suppression_ci: Dict[str, Any] = field(default_factory=dict)
    views: Dict[str, Any] = field(default_factory=dict)
    latency_mean_ms: Optional[float] = None
    latency_median_ms: Optional[float] = None
    latency_p95_ms: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def load_ground_truth(csv_path: str | Path) -> Dict[str, str]:
    labels: Dict[str, str] = {}
    with open(csv_path, "r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            fid = row["finding_id"].strip()
            labels[fid] = normalize_truth(row["label"])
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
            preds[fid] = normalize_prediction(row["verdict"]) if has_verdict else "TP"
            if has_latency and row.get("latency_ms", "").strip():
                latencies.append(float(row["latency_ms"]))
    return preds, latencies


def compute_metrics(
    ground_truth: Dict[str, str],
    predictions: Dict[str, str],
    latencies_ms: Optional[Sequence[float]] = None,
    baseline_predictions: Optional[Dict[str, str]] = None,
) -> EvalMetrics:
    res = compute_all_views(ground_truth, predictions, latencies_ms=latencies_ms)
    c = res["counts"]
    lat = res["latency"]

    fp_suppression_yield: Optional[float] = None
    recall_retention: Optional[float] = None
    if baseline_predictions is not None:
        base = compute_all_views(ground_truth, baseline_predictions)
        base_fp = base["counts"]["fp"]
        base_tp = base["counts"]["tp"]
        if base_fp > 0:
            fp_suppression_yield = round((base_fp - c["fp"]) / base_fp, 4)
        if base_tp > 0:
            recall_retention = round(c["tp"] / base_tp, 4)

    return EvalMetrics(
        total_labeled=res["n"],
        tp=c["tp"],
        fp=c["fp"],
        fn=c["fn"],
        tn=c["tn"],
        needs_review=c["unsure"],
        missing_predictions=res["missing"],
        precision=res["precision"],
        recall=res["recall"],
        f1=res["f1"],
        false_positive_rate=res["false_positive_rate"],
        false_discovery_rate=res["false_discovery_rate"],
        fp_suppression=res["fp_suppression"],
        fp_suppression_yield=fp_suppression_yield,
        recall_retention=recall_retention,
        coverage=res["coverage"],
        unsure_rate=res["unsure_rate"],
        precision_ci=res["precision_ci"],
        recall_ci=res["recall_ci"],
        false_positive_rate_ci=res["false_positive_rate_ci"],
        fp_suppression_ci=res["fp_suppression_ci"],
        views=res["views"],
        latency_mean_ms=lat["mean_ms"] if lat["n"] > 0 else None,
        latency_median_ms=lat["median_ms"] if lat["n"] > 0 else None,
        latency_p95_ms=lat["p95_ms"] if lat["n"] > 0 else None,
    )


def format_report(metrics: EvalMetrics) -> str:
    p_ci = metrics.precision_ci
    r_ci = metrics.recall_ci
    s_ci = metrics.fp_suppression_ci
    lines = [
        f"Labeled findings     : n = {metrics.total_labeled}",
        f"TP/FP/TN/FN (flagged): {metrics.tp} / {metrics.fp} / {metrics.tn} / {metrics.fn} (UNSURE={metrics.needs_review})",
        f"Precision            : {metrics.precision:.4f} (95% CI [{p_ci.get('low', 0):.4f}, {p_ci.get('high', 0):.4f}])",
        f"Recall               : {metrics.recall:.4f} (95% CI [{r_ci.get('low', 0):.4f}, {r_ci.get('high', 0):.4f}])",
        f"F1                   : {metrics.f1:.4f}",
        f"False-Positive Rate  : {metrics.false_positive_rate:.4f} (FP/(FP+TN))",
        f"False-Discovery Rate : {metrics.false_discovery_rate:.4f} (FP/(TP+FP))",
        f"FP Suppression       : {metrics.fp_suppression:.4f} (TN/(TN+FP), 95% CI [{s_ci.get('low', 0):.4f}, {s_ci.get('high', 0):.4f}])",
        f"Coverage / UNSURE    : {metrics.coverage:.4f} / {metrics.unsure_rate:.4f}",
    ]
    if metrics.missing_predictions:
        lines.append(f"Missing predictions  : {metrics.missing_predictions}")
    if metrics.fp_suppression_yield is not None:
        lines.append(f"FP Suppression Yield : {metrics.fp_suppression_yield:.4f}")
    if metrics.recall_retention is not None:
        lines.append(f"Recall Retention     : {metrics.recall_retention:.4f}")
    if metrics.latency_mean_ms is not None:
        lines.append(f"Latency med/mean/p95 : {metrics.latency_median_ms:.2f} / {metrics.latency_mean_ms:.2f} / {metrics.latency_p95_ms:.2f} ms")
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
