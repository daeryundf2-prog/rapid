"""Deterministic bounds for the files stage's SequenceMatcher fallback."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import files, textdup_engine
from tests.textdup_synthetic import corpus_candidates, write_corpus


class WorkLimitTests(unittest.TestCase):
    def test_default_limits_intervene_on_large_same_format_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_corpus(root, count=2, size=32768, families=1, seed=20293970)
            with patch.dict(os.environ, {textdup_engine.ENGINE_ENV: "python"}):
                stats = {}
                files.build_fuzzy_text_duplicate_groups(corpus_candidates(root), stats=stats)
        self.assertGreater(stats["budget_skipped_pair_count"], 0)
        self.assertIn("ratio_pair_work_limit", stats["truncation_reasons"])
        self.assertEqual(stats["ratio_pair_count"], 0)

    def test_repeated_subranges_are_charged_on_each_engine(self):
        # These rotations split the longest match and require more than one search.
        texts = ["abcdefgh ijklmnop x qrstuvwx", "abcdxfgh ijklmnop y qrstuvwx", "abcdwfgh ijklmnop z qrstuvwx"]
        tokens = [set(text.split()) for text in texts]
        native, problem = textdup_engine.load_textdup_extension()
        if not native and os.environ.get("RAPIDTRIAGE_REQUIRE_RUST_TEXTDUP") == "1":
            self.fail(problem)
        def compare(engine, threads, **limits):
            with patch.dict(os.environ, {textdup_engine.ENGINE_ENV: engine}), patch.object(textdup_engine, "textdup_threads", return_value=threads):
                result = files.near_duplicate_text_pairs(texts, tokens, min_similarity=0.82, ratio_char_budget=1000, **limits)
            self.assertEqual(result.engine, engine)
            return result._replace(engine=None, engine_requested=None)
        # Count every left position and each indexed right position it could visit in
        # the full range. Later matching blocks must consume additional work.
        initial = len(texts[0]) + sum(texts[1].count(c) for c in texts[0])
        cases = [
            {"ratio_pair_work_limit": initial, "ratio_work_budget": 10000},
            {"ratio_pair_work_limit": 10000, "ratio_work_budget": initial},
            {"ratio_pair_work_limit": 10000, "ratio_work_budget": 10000},
        ]
        capped, shared, full = [compare("python", 1, **case) for case in cases]
        self.assertGreater(capped.pair_work_skipped_pairs, 0)
        self.assertGreater(shared.run_work_skipped_pairs, 0)
        self.assertGreater(full.ratio_work, initial * 3)
        self.assertEqual(full.pairs, [(0, 1), (0, 2), (1, 2)])
        self.assertEqual(full.budget_skipped_pairs, 0)
        if native:
            for threads in (1, 4):
                for case, expected in zip(cases, (capped, shared, full)):
                    self.assertEqual(compare("rust", threads, **case), expected)
