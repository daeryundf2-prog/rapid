"""One comparison rule for the rows of Rapid and of a trusted tool (``rapidtriage.core.trusted_diff``)."""

from __future__ import annotations

import unittest

from rapidtriage.core.e01.trusted_diff import build_image_workflow_trusted_diff
from rapidtriage.core.trusted_diff import compare_trusted_rows


def numbered(build, number):
    return lambda rapid, trusted, *, trusted_tool: build(number, rapid, trusted, trusted_tool=trusted_tool)


# WHY: Row schema: builder, tool, the fields that only name the record, and one value of the record.
BUILDERS = {
    "image": (numbered(build_image_workflow_trusted_diff, 22), "ftk imager", {"source_path": "a.e01"}, ("source_sha256", "aa", "bb")),
}


class TrustedDiffRuleTests(unittest.TestCase):
    def test_rows_paired_by_their_name_alone_do_not_pass(self) -> None:
        for name, (build, tool, identity, value) in BUILDERS.items():
            with self.subTest(name):
                result = build([identity], [identity], trusted_tool=tool)
                self.assertEqual((result["status"], result["matched_count"], result["uncompared_count"]), ("diffs-present", 0, 1))
                self.assertTrue(result["trusted_tool_recognized"])
                self.assertFalse(result["commercial_grade_evidence"])
                self.assertTrue(result["reportability_decision"]["blockers"])
                field, one, other = value or ("timestamp", "2024", "")
                same = build([{**identity, field: one}], [{**identity, field: one}], trusted_tool=tool)
                self.assertEqual((same["status"], same["matched_count"], same["field_comparison_counts"][field]), ("pass", 1, {"equal": 1}))
                blank = build([{**identity, field: one}], [identity], trusted_tool=tool)
                self.assertEqual(blank["status"], "diffs-present")
                if other:
                    different = build([{**identity, field: one}], [{**identity, field: other}], trusted_tool=tool)
                    self.assertEqual((different["status"], different["mismatch_count"], different["matched_count"]), ("diffs-present", 1, 0))

    def test_row_with_two_differences_is_one_row(self) -> None:
        """matched_count counts rows, not rows minus differing fields."""
        result = compare_trusted_rows(
            {"a": {"width": "1", "height": "1"}},
            {"a": {"width": "2", "height": "2"}},
            trusted_tool="tool",
            recognized_tools={"tool"},
            mode="m",
            key_label="k",
            failed_decision="d",
            blockers=["b"],
            identity=(),
        )
        self.assertEqual((result["matched_count"], result["mismatch_count"]), (0, 1))

    def test_unknown_tool_or_no_rows_never_pass(self) -> None:
        rows = {"a": {"timestamp": "2024"}}
        for rapid, trusted, tool in ((rows, rows, "other"), ({}, {}, "tool")):
            result = compare_trusted_rows(
                rapid, trusted, trusted_tool=tool, recognized_tools={"Tool"}, mode="m", key_label="k", failed_decision="d", blockers=["b"], identity=()
            )
            self.assertEqual(result["status"], "diffs-present")


if __name__ == "__main__":
    unittest.main()
