import unittest

from scripts.check_comments import classify, comments, new_comments, without_moves


class CommentPolicyTests(unittest.TestCase):
    def test_distinguishes_evidence_rationale_from_workarounds_and_todos(self):
        for text, expected in (
            ("# WHY: UTC preserves the source timestamp offset.", "why"),
            ("// WHY: this is simpler", "missing-evidence-rationale"),
            ("// WHY: cleaner formatting", "missing-evidence-rationale"),
            ("// TODO: record evidence", "todo-without-issue"),
            ("// WHY: TODO #12 preserve evidence offsets.", "why"),
            ("// WHY: FIXME in PR 12 preserves the source timestamp.", "why"),
            ("/* WHY: workaround for a lost evidence row */", "workaround"),
            ("# WHY: broad except avoids evidence retries; catch all errors just in case.", "workaround"),
            ("// WHY: evidence timestamps define a retry grace period.", "why"),
            ("# SPDX-License-Identifier: MIT", "directive-or-notice"),
        ):
            with self.subTest(text=text):
                self.assertEqual(classify(text), expected)

    def test_comments_in_strings_do_not_count_and_moved_lines_are_ignored(self):
        source = 'label = "# TODO"\n# prior\nvalue = 1  # new\n'
        after = comments({"work": ("collector.py", source)})["work"]
        self.assertEqual(
            list(new_comments([(1, "# prior")], after)),
            [(3, "missing-evidence-rationale")],
        )
        self.assertEqual(list(new_comments(after, after)), [])

    def test_a_comment_moved_to_another_file_is_not_new_but_its_second_copy_is(self):
        parsed = {
            ("old.py", "before"): [(1, "# moved"), (2, "# kept")],
            ("old.py", "after"): [(1, "# kept")],
            ("deleted.py", "before"): [(1, "# gone")],
            ("new.py", "after"): [(1, "# moved"), (2, "# moved"), (3, "# gone"), (4, "# kept")],
        }
        self.assertEqual(
            dict(without_moves(parsed)),
            {"old.py": [], "new.py": [(2, "# moved"), (4, "# kept")]},
        )

    def test_wrapped_sidecar_rationale_is_one_comment(self):
        old = (
            "            # WHY: Keep the digest of the original sidecar bytes "
            "when decoding a non-UTF-8 export for display.\n"
        )
        wrapped = old.replace("bytes when", "bytes\n            # when")
        parsed = comments({"old": ("vendor.py", old), "new": ("vendor.py", wrapped)})
        self.assertEqual(list(new_comments(parsed["old"], parsed["new"])), [(1, "why")])

    def test_rationale_stops_at_independent_comments(self):
        source = (
            "# WHY: Preserve the\n"
            "# evidence offset.\n"
            "# TODO: repair offset\n"
            "# WHY: Preserve the digest.\n"
            "# WHY: simplify bookkeeping\n"
            "    # independent comment\n"
            "\n"
            "# another comment\n"
            "x = 1  # WHY: identifies the source record.\n"
            "       # standalone comment\n"
        )
        parsed = comments({"new": ("collector.py", source)})["new"]
        self.assertEqual(
            list(new_comments([], parsed)),
            [
                (1, "why"),
                (3, "todo-without-issue"),
                (4, "why"),
                (5, "missing-evidence-rationale"),
                (6, "missing-evidence-rationale"),
                (8, "missing-evidence-rationale"),
                (9, "why"),
                (10, "missing-evidence-rationale"),
            ],
        )

    def test_wrapping_an_evidence_phrase_preserves_its_classification(self):
        for phrase in ("row identity", "source record", "chain of custody"):
            with self.subTest(phrase=phrase):
                old = f"# WHY: Preserve {phrase}.\n"
                wrapped = old.replace(phrase, phrase.replace(" ", "\n# "))
                parsed = comments({"old": ("rows.py", old), "new": ("rows.py", wrapped)})
                self.assertEqual(list(new_comments([], parsed["old"])), [(1, "why")])
                self.assertEqual(list(new_comments(parsed["old"], parsed["new"])), [(1, "why")])
