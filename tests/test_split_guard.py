import tempfile
import unittest
from pathlib import Path

from vulnguard.corpus import (
    SplitAccessError,
    assign_split_by_hash,
    build_or_load_split,
    load_full_corpus,
    select_split_cases,
)


class TestSplitGuard(unittest.TestCase):
    def test_deterministic_hash_split_and_guard(self):
        self.assertEqual(assign_split_by_hash("BM-01"), assign_split_by_hash("BM-01"))
        with tempfile.TemporaryDirectory() as td:
            split_path = Path(td) / "split.json"
            corpus = load_full_corpus(labeled_csv=Path(td) / "missing.csv")
            self.assertEqual(corpus["curated_count"], 24)
            self.assertIn("author-written", corpus["warning"])

            smap = build_or_load_split(corpus["cases"], split_path=split_path)
            self.assertTrue(split_path.is_file())
            self.assertEqual(len(smap), 24)

            tune = select_split_cases(corpus["cases"], smap, "tune", purpose="tune")
            self.assertTrue(len(tune) >= 12)

            # Tuning scripts MUST be blocked from reading final split.
            with self.assertRaises(SplitAccessError):
                select_split_cases(corpus["cases"], smap, "final", purpose="tune")
            with self.assertRaises(SplitAccessError):
                select_split_cases(corpus["cases"], smap, "final", purpose="final_eval", allow_final=False)

            final = select_split_cases(
                corpus["cases"], smap, "final", purpose="final_eval", allow_final=True
            )
            self.assertEqual(len(tune) + len(final), 24)
            self.assertTrue(set(c.case_id for c in tune).isdisjoint(c.case_id for c in final))


if __name__ == "__main__":
    unittest.main()
