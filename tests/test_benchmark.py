import unittest

from vulnguard.benchmark import BENCHMARK_CORPUS, run_live_benchmark


class TestLiveBenchmark(unittest.TestCase):
    def test_corpus_balanced_and_includes_injections(self):
        tps = [c for c in BENCHMARK_CORPUS if c.label == "TP"]
        fps = [c for c in BENCHMARK_CORPUS if c.label == "FP"]
        self.assertEqual(len(tps), 12)
        self.assertEqual(len(fps), 12)
        self.assertTrue(any(c.category == "Prompt Injection" for c in tps))

    def test_live_benchmark_mock_tune_split_and_injection_eval(self):
        rep = run_live_benchmark(provider="mock", mode="adaptive", split="tune", purpose="tune")
        self.assertEqual(rep["split"], "tune")
        self.assertEqual(rep["case_count"], len(rep["cases"]))
        self.assertGreater(rep["case_count"], 10)
        self.assertGreater(rep["vulnguard"]["precision"], rep["baseline"]["precision"])
        self.assertLess(rep["vulnguard"]["false_positive_rate"], rep["baseline"]["false_positive_rate"])
        self.assertEqual(rep["vulnguard"]["recall"], 1.0)
        self.assertIn("metadata", rep)
        self.assertIn("prompt_version", rep["metadata"])
        self.assertIn("rule_set_hash", rep["metadata"])
        self.assertIn("reason_code_breakdown", rep)


if __name__ == "__main__":
    unittest.main()
