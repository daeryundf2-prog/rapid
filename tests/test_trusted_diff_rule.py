"""One comparison rule for the rows of Rapid and of a trusted tool (``rapidtriage.core.trusted_diff``)."""

from __future__ import annotations

import unittest

from rapidtriage.artifacts.android.trusted_diff import build_android_trusted_diff
from rapidtriage.artifacts.media.accuracy import build_media_trusted_diff
from rapidtriage.artifacts.mobile.correlation.trusted_diff import (
    build_mobile_correlation_trusted_diff,
)
from rapidtriage.artifacts.mobile.gates import build_mobile_trusted_diff
from rapidtriage.artifacts.mobile.messengers.trusted_diff import (
    build_chat_app_trusted_diff,
)
from rapidtriage.artifacts.windows.browser.trusted_diff import (
    build_browser_storage_trusted_diff,
)
from rapidtriage.artifacts.windows.filesystem.trusted_diff import build_mft_trusted_diff
from rapidtriage.artifacts.windows.prefetch.trusted_diff import (
    build_prefetch_diff_payload,
)
from rapidtriage.artifacts.windows.recent_files.trusted_diff import (
    build_lnk_trusted_diff,
)
from rapidtriage.artifacts.windows.search_index.trusted_diff import (
    build_simple_trusted_row_diff,
)
from rapidtriage.artifacts.windows.shellbags.trusted_diff import (
    build_shellbag_trusted_diff,
)
from rapidtriage.artifacts.windows.system.trusted_diff import build_system_trusted_diff
from rapidtriage.core.analysis.trusted_diff import build_analysis_trusted_diff
from rapidtriage.core.e01.trusted_diff import build_image_workflow_trusted_diff
from rapidtriage.core.ocr_queue.review_evidence import build_ocr_queue_trusted_diff
from rapidtriage.core.trusted_diff import compare_trusted_rows


def by(field, rows):
    return {row[field]: row for row in rows}


def edb(rapid, trusted, *, trusted_tool):
    return build_simple_trusted_row_diff(
        by("path", rapid), by("path", trusted), trusted_tool=trusted_tool, recognized_tools={"tool"}, mode="m", blocker="b", key_label="k"
    )


def prefetch(rapid, trusted, *, trusted_tool):
    return build_prefetch_diff_payload(by("executable", rapid), by("executable", trusted), trusted_tool=trusted_tool)


def numbered(build, number):
    return lambda rapid, trusted, *, trusted_tool: build(number, rapid, trusted, trusted_tool=trusted_tool)


# WHY: Row schema: builder, tool, the fields that only name the record, and one value of the record.
BUILDERS = {
    "android": (numbered(build_android_trusted_diff, 0), "aapt", {"package": "a.b", "source_path": "a.apk"}, ("dex_count", "2", "3")),
    "media": (numbered(build_media_trusted_diff, 56), "exiftool-json", {"source_path": "a.jpg"}, ("width", "10", "11")),
    "mobile": (numbered(build_mobile_trusted_diff, 0), "cellebrite", {"event_type": "sms", "source_record_id": "7"}, ("message_text_sha256", "aa", "bb")),
    "mobile-correlation": (build_mobile_correlation_trusted_diff, "axiom", {"kind": "sms", "message_id": "7"}, None),
    "messenger": (numbered(build_chat_app_trusted_diff, 0), "axiom", {"service": "x", "message_id": "7"}, ("message_text_sha256", "aa", "bb")),
    "browser": (build_browser_storage_trusted_diff, "hindsight", {"browser": "chrome", "storage_name": "ls"}, ("file_count", "2", "3")),
    "mft": (build_mft_trusted_diff, "mftecmd", {"record_number": "40", "file_path": "\\a"}, ("timestamp", "2024", "2025")),
    "prefetch": (prefetch, "pecmd", {"executable": "a.exe"}, ("run_count", "2", "3")),
    "lnk": (build_lnk_trusted_diff, "lecmd", {"target_path": "c:\\a"}, ("target_file_size", "2", "3")),
    "edb": (edb, "tool", {"path": "c:\\a"}, ("content", "2", "3")),
    "shellbags": (build_shellbag_trusted_diff, "sbecmd", {"source_key_path": "bagmru\\0"}, ("cell_offset", "2", "3")),
    "system": (build_system_trusted_diff, "velociraptor", {"family": "task-scheduler", "name": "t", "source_path": "t.xml"}, ("arguments", "2", "3")),
    "analysis": (numbered(build_analysis_trusted_diff, 60), "duplicate-manifest-review", {"group_id": "g", "fingerprint": "f"}, ("match_count", "2", "3")),
    "image": (numbered(build_image_workflow_trusted_diff, 22), "ftk imager", {"source_path": "a.e01"}, ("source_sha256", "aa", "bb")),
    "ocr": (numbered(build_ocr_queue_trusted_diff, 58), "ocr-engine-log", {"queue_id": "q"}, ("status", "2", "3")),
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
        """Before, matched_count of the media and OCR comparisons was rows minus differing fields: -1 here."""
        rows = [{"source_path": "a.jpg", "width": "1", "height": "1"}], [{"source_path": "a.jpg", "width": "2", "height": "2"}]
        result = build_media_trusted_diff(56, *rows, trusted_tool="exiftool-json")
        self.assertEqual((result["matched_count"], result["mismatch_count"]), (0, 2))

    def test_entity_rows_compare_their_count(self) -> None:
        """Rapid writes ``count``; without it no value of an entity was compared."""
        entity = {"type": "email", "value": "a@b.c"}
        result = build_analysis_trusted_diff(47, [{**entity, "count": 3}], [{**entity, "count": 4}], trusted_tool="analyst-entity-review")
        self.assertEqual((result["status"], result["mismatches"][0]["field"]), ("diffs-present", "source_count"))

    def test_unknown_tool_or_no_rows_never_pass(self) -> None:
        rows = {"a": {"timestamp": "2024"}}
        for rapid, trusted, tool in ((rows, rows, "other"), ({}, {}, "tool")):
            result = compare_trusted_rows(
                rapid, trusted, trusted_tool=tool, recognized_tools={"Tool"}, mode="m", key_label="k", failed_decision="d", blockers=["b"], identity=()
            )
            self.assertEqual(result["status"], "diffs-present")


if __name__ == "__main__":
    unittest.main()
