import unittest

from scripts.check_comments import classify, comments, new_comments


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
