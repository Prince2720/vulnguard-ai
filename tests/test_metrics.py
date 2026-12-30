import unittest

from vulnguard.metrics import (
    compute_all_views,
    compute_latency_stats,
    compute_view,
    estimated_cvss_for_cwe,
    wilson_ci,
)


class TestMetricsFormulas(unittest.TestCase):
    def test_hand_computed_confusion_matrix_and_three_unsure_views(self):
        # 10 cases: 5 true TP, 5 true FP
        # TP cases: t1=TP, t2=TP, t3=TP, t4=FP (FN), t5=UNSURE
        # FP cases: f1=FP (TN), f2=FP (TN), f3=FP (TN), f4=TP (FP), f5=UNSURE
        truth = {
            "t1": "TP", "t2": "TP", "t3": "TP", "t4": "TP", "t5": "TP",
            "f1": "FP", "f2": "FP", "f3": "FP", "f4": "FP", "f5": "FP",
        }
        preds = {
            "t1": "TP", "t2": "TP", "t3": "TP", "t4": "FP", "t5": "NEEDS_REVIEW",
            "f1": "FP", "f2": "FP", "f3": "FP", "f4": "TP", "f5": "UNSURE",
        }

        # View 1: UNSURE as flagged -> TP=4, FN=1, TN=3, FP=2
        fl = compute_view(truth, preds, "flagged")
        self.assertEqual(fl["confusion"], {"tp": 4, "fp": 2, "tn": 3, "fn": 1, "unsure": 2})
        self.assertAlmostEqual(fl["precision"], 4 / 6, places=4)
        self.assertAlmostEqual(fl["recall"], 4 / 5, places=4)
        self.assertAlmostEqual(fl["false_positive_rate"], 2 / 5, places=4)      # FP/(FP+TN)
        self.assertAlmostEqual(fl["false_discovery_rate"], 2 / 6, places=4)     # FP/(TP+FP)
        self.assertAlmostEqual(fl["fp_suppression"], 3 / 5, places=4)           # TN/(TN+FP)
        self.assertAlmostEqual(fl["coverage"], 8 / 10, places=4)
        self.assertAlmostEqual(fl["unsure_rate"], 2 / 10, places=4)

        # View 2: UNSURE as dismissed -> TP=3, FN=2, TN=4, FP=1
        dm = compute_view(truth, preds, "dismissed")
        self.assertEqual(dm["confusion"], {"tp": 3, "fp": 1, "tn": 4, "fn": 2, "unsure": 2})
        self.assertAlmostEqual(dm["precision"], 3 / 4, places=4)
        self.assertAlmostEqual(dm["recall"], 3 / 5, places=4)
        self.assertAlmostEqual(dm["false_positive_rate"], 1 / 5, places=4)
        self.assertAlmostEqual(dm["fp_suppression"], 4 / 5, places=4)

        # View 3: UNSURE excluded -> TP=3, FN=1, TN=3, FP=1
        ex = compute_view(truth, preds, "excluded")
        self.assertEqual(ex["confusion"], {"tp": 3, "fp": 1, "tn": 3, "fn": 1, "unsure": 2})
        self.assertAlmostEqual(ex["precision"], 3 / 4, places=4)
        self.assertAlmostEqual(ex["recall"], 3 / 4, places=4)
        self.assertAlmostEqual(ex["false_positive_rate"], 1 / 4, places=4)
        self.assertAlmostEqual(ex["fp_suppression"], 3 / 4, places=4)

        all_v = compute_all_views(truth, preds, latencies_ms=[10, 20, 30, 40])
        self.assertEqual(all_v["n"], 10)
        self.assertEqual(all_v["latency"]["median_ms"], 25.0)
        self.assertEqual(all_v["latency"]["mean_ms"], 25.0)
        self.assertEqual(set(all_v["views"].keys()), {"unsure_as_flagged", "unsure_as_dismissed", "unsure_excluded"})

    def test_wilson_ci_bounds_and_zero_case(self):
        zero = wilson_ci(0, 0)
        self.assertEqual(zero, {"low": 0.0, "high": 0.0, "n": 0})
        ci = wilson_ci(8, 10)
        # Known Wilson 95% CI for 8/10 ≈ [0.4902, 0.9433]
        self.assertAlmostEqual(ci["low"], 0.4902, places=3)
        self.assertAlmostEqual(ci["high"], 0.9433, places=3)
        self.assertEqual(ci["n"], 10)
        # Small sample perfect score must NOT claim [1.0, 1.0]
        perf = wilson_ci(12, 12)
        self.assertLess(perf["low"], 1.0)
        self.assertEqual(perf["high"], 1.0)

    def test_latency_and_estimated_cvss_map(self):
        st = compute_latency_stats([100, 50, 200])
        self.assertEqual(st["median_ms"], 100.0)
        self.assertEqual(st["p95_ms"], 200.0)
        self.assertIsNone(estimated_cvss_for_cwe("CWE-89", has_finding=False)["score"])
        self.assertEqual(estimated_cvss_for_cwe("CWE-89", has_finding=True)["score"], 8.8)
        self.assertTrue(estimated_cvss_for_cwe("CWE-89")["estimated"])


if __name__ == "__main__":
    unittest.main()
