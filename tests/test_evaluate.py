import csv
import json
import tempfile
import unittest
from pathlib import Path

from eval.evaluate import compute_metrics, main as eval_main


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, object]]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for row in rows:
            w.writerow(row)


class TestEvaluate(unittest.TestCase):
    def test_metrics_and_baseline_suppression(self):
        truth = {
            "f1": "TP",
            "f2": "TP",
            "f3": "FP",
            "f4": "FP",
            "f5": "FP",
            "f6": "FP",
        }
        baseline = {fid: "TP" for fid in truth}  # raw scanner flags everything
        triaged = {
            "f1": "TP",
            "f2": "TP",
            "f3": "TP",  # 1 remaining FP
            "f4": "FP",
            "f5": "FP",
            "f6": "FP",
        }
        m = compute_metrics(
            truth,
            triaged,
            latencies_ms=[100.0, 200.0, 300.0, 400.0, 500.0],
            baseline_predictions=baseline,
        )
        self.assertEqual((m.tp, m.fp, m.fn, m.tn), (2, 1, 0, 3))
        self.assertAlmostEqual(m.precision, 0.6667, places=4)
        self.assertEqual(m.recall, 1.0)
        # Corrected exact formulas: FPR = FP/(FP+TN) = 1/4 = 0.25; FDR = FP/(TP+FP) = 1/3 = 0.3333
        self.assertAlmostEqual(m.false_positive_rate, 0.25, places=4)
        self.assertAlmostEqual(m.false_discovery_rate, 0.3333, places=4)
        self.assertAlmostEqual(m.fp_suppression, 0.75, places=4)
        self.assertEqual(m.fp_suppression_yield, 0.75)
        self.assertEqual(m.recall_retention, 1.0)
        self.assertEqual(m.coverage, 1.0)
        self.assertEqual(m.latency_mean_ms, 300.0)
        self.assertEqual(m.latency_median_ms, 300.0)
        self.assertEqual(m.latency_p95_ms, 500.0)

    def test_needs_review_counted_as_alert(self):
        truth = {"a": "TP", "b": "FP"}
        preds = {"a": "TP", "b": "NEEDS_REVIEW"}
        m = compute_metrics(truth, preds)
        self.assertEqual(m.needs_review, 1)
        self.assertEqual((m.tp, m.fp, m.fn, m.tn), (1, 1, 0, 0))

    def test_cli_json_output(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gt = root / "gt.csv"
            raw = root / "raw.csv"
            pred = root / "pred.csv"
            out = root / "metrics.json"
            _write_csv(gt, ["finding_id", "label"], [
                {"finding_id": "1", "label": "TP"},
                {"finding_id": "2", "label": "FP"},
                {"finding_id": "3", "label": "FP"},
            ])
            _write_csv(raw, ["finding_id"], [
                {"finding_id": "1"},
                {"finding_id": "2"},
                {"finding_id": "3"},
            ])
            _write_csv(pred, ["finding_id", "verdict", "latency_ms"], [
                {"finding_id": "1", "verdict": "TRUE_POSITIVE", "latency_ms": "120"},
                {"finding_id": "2", "verdict": "FALSE_POSITIVE", "latency_ms": "90"},
                {"finding_id": "3", "verdict": "FALSE_POSITIVE", "latency_ms": "110"},
            ])
            rc = eval_main([str(gt), str(pred), "--baseline", str(raw), "--json", str(out)])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["precision"], 1.0)
            self.assertEqual(data["recall"], 1.0)
            self.assertEqual(data["fp_suppression_yield"], 1.0)


if __name__ == "__main__":
    unittest.main()
