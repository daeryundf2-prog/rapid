"""Near-duplicate text comparison of the files stage: Rust engine vs the Python reference.

``PythonReferenceTests`` (the character budget and its disclosure) run everywhere. The differential
tests need the Rust build (``python scripts/build-native-accel.py --crate rapid-textdup``): skipped
without it, a failure with ``RAPIDTRIAGE_REQUIRE_RUST_TEXTDUP=1`` or
``RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES=1`` (CI). ``RAPIDTRIAGE_TEXTDUP_FUZZ_CASES`` sets the number of
seeded random pairs compared with the running interpreter's ``difflib`` (default 20,000).
"""

from __future__ import annotations

import difflib
import json
import os
import random
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from rapidtriage.core import files, native_engines, textdup_engine
from tests.textdup_synthetic import WORDS_EN, WORDS_KO, corpus_candidates, write_corpus

REQUIRE = "1" in (os.environ.get("RAPIDTRIAGE_REQUIRE_RUST_TEXTDUP"), os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES"))
FUZZ_CASES = int(os.environ.get("RAPIDTRIAGE_TEXTDUP_FUZZ_CASES", "20000"))
MIN_SIMILARITY = 0.82
WORDS = WORDS_KO[:5] + WORDS_EN[:6]


def native_module():
    module, problem = textdup_engine.load_textdup_extension()
    if module is None and REQUIRE:
        raise AssertionError(f"rapid_textdup_native is required but not usable: {problem}")
    return module


def stage(candidates: list[files.FileCandidate], engine: str, **options: object) -> tuple[list[dict[str, object]], dict[str, object]]:
    stats: dict[str, object] = {}
    with unittest.mock.patch.dict(os.environ, {textdup_engine.ENGINE_ENV: engine}):
        groups = files.build_fuzzy_text_duplicate_groups(candidates, stats=stats, **options)  # type: ignore[arg-type]
    return groups, stats


def accounting(result: files.NearDuplicatePairs) -> tuple[object, ...]:
    """``(pairs, ratio_pairs, ratio_chars, budget_skipped_pairs)``, the native function's tuple."""
    return result.pairs, result.ratio_pairs, result.ratio_chars, result.budget_skipped_pairs


def random_pair(rng: random.Random) -> tuple[str, str]:
    alphabets = ("ab", "abc ", "abcdefgh ", "가나다라마바사 ", "0123456789abcdef ,.", "".join(chr(0xAC00 + i) for i in range(600)) + " ")
    alphabet = rng.choice(alphabets)
    # Lengths straddle the autojunk threshold (len(b) >= 200) and the popularity bound.
    a = "".join(rng.choices(alphabet, k=rng.choice((0, 1, 5, 50, 199, 200, 201, 450, 1200))))
    mode = rng.randrange(4)
    if mode == 0:
        b = "".join(rng.choices(alphabet, k=rng.choice((0, 3, 199, 200, 201, 800))))
    elif mode == 1:  # point mutations
        chars = list(a)
        for _ in range(max(1, len(chars) // 12)):
            if chars:
                chars[rng.randrange(len(chars))] = rng.choice(alphabet)
        b = "".join(chars)
    elif mode == 2:  # inserted / deleted block
        cut = rng.randrange(len(a) + 1)
        b = a[:cut] + "".join(rng.choices(alphabet, k=rng.randrange(40))) + a[cut + rng.randrange(30) :]
    else:
        b = a[::-1] if rng.random() < 0.5 else a + a
    return a, b


class PythonReferenceTests(unittest.TestCase):
    """The character budget of the Python reference: order, accounting and disclosure."""

    TEXTS = ("abcdefgh ij", "abcdefgh ik", "abcdefgh il")

    def pairs(self, budget: int) -> tuple[object, ...]:
        tokens = [set(text.split()) for text in self.TEXTS]
        return accounting(files.python_near_duplicate_pairs(self.TEXTS, tokens, min_similarity=0.8, ratio_char_budget=budget))

    def test_the_budget_stops_ratio_in_left_right_order(self) -> None:
        self.assertEqual(self.pairs(2**30), ([(0, 1), (0, 2), (1, 2)], 3, 66, 0))
        self.assertEqual(self.pairs(44), ([(0, 1), (0, 2)], 2, 44, 1))
        # (0, 2) does not fit in 43: no later pair runs ratio() either, even one that would fit.
        self.assertEqual(self.pairs(43), ([(0, 1)], 1, 22, 2))
        self.assertEqual(self.pairs(0), ([], 0, 0, 3))

    def test_token_links_are_free_and_never_skipped(self) -> None:
        texts = ["alpha beta gamma delta", "delta gamma beta alpha", "alpha beta gamma delta"]
        tokens = [set(text.split()) for text in texts]
        result = files.python_near_duplicate_pairs(texts, tokens, min_similarity=0.82, ratio_char_budget=0)
        self.assertEqual(accounting(result), ([(0, 1), (0, 2), (1, 2)], 0, 0, 0))

    def test_a_reached_budget_is_disclosed_and_rows_stay_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_corpus(root, count=12, size=600, families=1, seed=7)
            candidates = corpus_candidates(root)
            full_groups, full = stage(candidates, "python")
            capped_groups, capped = stage(candidates, "python", ratio_char_budget=int(full["ratio_char_count"]) // 3)
            again_groups, again = stage(candidates, "python", ratio_char_budget=int(full["ratio_char_count"]) // 3)
        self.assertGreater(int(full["ratio_pair_count"]), 3)
        self.assertEqual((full["budget_exhausted"], full["truncated"], full["truncation_reasons"]), (False, False, []))
        self.assertEqual((full["engine"], full["engine_requested"]), ("python", "python"))
        self.assertTrue(capped["budget_exhausted"])
        self.assertTrue(capped["truncated"])
        self.assertEqual(capped["truncation_reasons"], ["ratio_char_budget"])
        self.assertGreater(int(capped["budget_skipped_pair_count"]), 0)
        self.assertLessEqual(int(capped["ratio_char_count"]), int(capped["ratio_char_budget"]))
        self.assertEqual(
            int(capped["ratio_pair_count"]) + int(capped["budget_skipped_pair_count"]), int(full["ratio_pair_count"])
        )
        self.assertEqual((capped_groups, capped), (again_groups, again))

    def test_no_engine_runs_without_a_pair(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "one.txt").write_text("alpha beta gamma delta epsilon", encoding="utf-8")
            with unittest.mock.patch.object(textdup_engine, "resolve_textdup_engine") as resolve:
                groups, stats = stage(corpus_candidates(root), "rust")
        resolve.assert_not_called()
        self.assertEqual(groups, [])
        self.assertEqual((stats["engine"], stats["engine_requested"], stats["ratio_pair_count"]), (None, None, 0))

    def test_a_failing_rust_engine_reruns_in_python_and_records_why(self) -> None:
        module = unittest.mock.Mock()
        module.near_duplicate_pairs.side_effect = RuntimeError("rapid-textdup panicked: boom")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_corpus(root, count=6, size=300, families=2, seed=3)
            candidates = corpus_candidates(root)
            expected, reference = stage(candidates, "python")
            with unittest.mock.patch.object(textdup_engine, "load_textdup_extension", return_value=(module, "")):
                with self.assertLogs(textdup_engine.LOGGER.name, "WARNING"):
                    groups, stats = stage(candidates, "rust")
        self.assertEqual(groups, expected)
        self.assertEqual((stats["engine"], stats["engine_requested"]), ("python", "rust"))
        self.assertEqual(stats["engine_fallback_reason"], "rust-failed: RuntimeError: rapid-textdup panicked: boom")
        self.assertEqual(
            {key: value for key, value in stats.items() if not key.startswith("engine")},
            {key: value for key, value in reference.items() if not key.startswith("engine")},
        )

    def test_the_engine_is_listed_with_the_other_native_engines(self) -> None:
        spec = next(spec for spec in native_engines.ENGINES if spec.key == "textdup")
        self.assertEqual((spec.crate, spec.module, spec.env_var), ("rapid-textdup", "rapid_textdup_native", textdup_engine.ENGINE_ENV))


@unittest.skipUnless(REQUIRE or textdup_engine.load_textdup_extension()[0] is not None, "rapid_textdup_native not built")
class RustParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.native = native_module()

    def test_sequence_ratios_are_bit_identical_to_difflib(self) -> None:
        self.assertGreaterEqual(FUZZ_CASES, 1)
        rng = random.Random(20261201)
        for case in range(FUZZ_CASES):
            a, b = random_pair(rng)
            matcher = difflib.SequenceMatcher(None, a, b)
            expected = (matcher.real_quick_ratio(), matcher.quick_ratio(), matcher.ratio())
            actual = tuple(self.native.sequence_ratios(a, b))
            if actual != expected:
                self.fail(f"case {case}: a={a!r} b={b!r} difflib={expected} rust={actual}")

    def test_pairs_and_budget_accounting_match_the_reference(self) -> None:
        rng = random.Random(20261202)
        for case in range(40):
            texts = []
            for _ in range(rng.randrange(2, 14)):
                if texts and rng.random() < 0.5:
                    base = list(rng.choice(texts))
                    for _ in range(rng.randrange(0, 6)):
                        if base:
                            base[rng.randrange(len(base))] = rng.choice("abc xyz가나")
                    texts.append("".join(base))
                else:
                    texts.append(" ".join(rng.choices(WORDS + ["a", "b", "c"], k=rng.choice((3, 20, 80, 150)))))
            tokens = [set(text.split()) for text in texts]
            total = files.python_near_duplicate_pairs(texts, tokens, min_similarity=MIN_SIMILARITY, ratio_char_budget=2**62).ratio_chars
            for budget in (0, total // 3, total // 2, total, 2**62):
                expected = files.python_near_duplicate_pairs(texts, tokens, min_similarity=MIN_SIMILARITY, ratio_char_budget=budget)
                for threads in (1, 4):
                    pairs, ratio_pairs, ratio_chars, skipped = self.native.near_duplicate_pairs(texts, MIN_SIMILARITY, budget, threads)
                    with self.subTest(case=case, budget=budget, threads=threads):
                        self.assertEqual(
                            ([tuple(pair) for pair in pairs], ratio_pairs, ratio_chars, skipped), accounting(expected)
                        )

    def test_stage_rows_and_manifest_are_byte_identical(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_corpus(root, count=40, size=1500, families=5, seed=20261203)
            candidates = corpus_candidates(root)
            for budget in (files.FUZZY_TEXT_RATIO_CHAR_BUDGET, 60_000):
                python_groups, python_stats = stage(candidates, "python", ratio_char_budget=budget)
                rust_groups, rust_stats = stage(candidates, "rust", ratio_char_budget=budget)
                with self.subTest(budget=budget):
                    self.assertGreater(len(python_groups), 0)
                    self.assertEqual(json.dumps(rust_groups, sort_keys=True), json.dumps(python_groups, sort_keys=True))
                    self.assertEqual(
                        files.build_duplicate_content_manifest([], fuzzy_text_groups=rust_groups)["manifest_hash"],
                        files.build_duplicate_content_manifest([], fuzzy_text_groups=python_groups)["manifest_hash"],
                    )
                    self.assertEqual((rust_stats["engine"], rust_stats["engine_requested"]), ("rust", "rust"))
                    self.assertEqual(python_stats["engine"], "python")
                    self.assertEqual(
                        {key: value for key, value in rust_stats.items() if not key.startswith("engine")},
                        {key: value for key, value in python_stats.items() if not key.startswith("engine")},
                    )
            self.assertTrue(stage(candidates, "rust", ratio_char_budget=60_000)[1]["budget_exhausted"])


if __name__ == "__main__":
    unittest.main()
