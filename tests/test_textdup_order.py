"""Copy times must not decide which text pairs get the ratio budget."""

import os
import tempfile
import unittest
from functools import partial
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import files


class TextdupOrderTests(unittest.TestCase):
    def test_reversing_copy_times_preserves_budgeted_group_and_counts(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, RAPIDTRIAGE_TEXTDUP_ENGINE="python"):
            root = Path(tmp).resolve()
            paths = []
            for i, letters in enumerate(("ab", "ab", "ba", "ba")):
                path = root / f"{i}.txt"
                path.write_text(letters[0] * 20 + letters[1] * 20 + f"{i} xx y", encoding="ascii")
                paths.append(path)
            # Scale the review's 200-file corpus to one affordable ratio comparison.
            bounded = partial(files.build_fuzzy_text_duplicate_groups, ratio_char_budget=2 * paths[0].stat().st_size)
            results = []
            for direction in (1, -1):
                for i, path in enumerate(paths):
                    stamp = 2000 + direction * i
                    os.utime(path, (stamp, stamp))
                with patch.object(files, "build_fuzzy_text_duplicate_groups", bounded):
                    result = files.run_files_scan(root)
                groups = result["fuzzy_text_duplicate_groups"]
                profile = result["summary"]["fuzzy_text_duplicate_profile"]
                results.append((groups, profile))
            self.assertEqual(results[0], results[1])
            groups, profile = results[0]
            self.assertEqual(groups[0]["paths"], [str(path) for path in paths[:2]])
            self.assertEqual((profile["ratio_pair_count"], profile["budget_skipped_pair_count"]), (1, 5))
            self.assertEqual(profile["comparison_order"], "relative-path-codepoint-ascending")
