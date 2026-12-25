"""A row of an earlier result and the row this release writes for it are one row; evidence with the same names is not touched."""

from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core import artifact_store, retired_details
from rapidtriage.core.review_carryover.rows import _Rows
from tests.test_reread_rows import follow

EARLIER = {
    "parser": "windows-usn-native", "parser_version": "windows-filesystem-v10", "file_path": "Users/a/plan.docx", "usn": 9001,
    "validation_required": True, "commercial_gap_ids": ["#13"], "commercial_grade_ready": False,
    "core_accuracy_gates": [{"gap_id": "#13"}], "ntfs_validation_matrix": [{"id": "usn", "passed": True}],
    "ntfs_report_citation_manifest": {"manifest_sha256": "a" * 64}, "ntfs_report_citation_manifest_hash": "a" * 64,
    "validation_checks": {"filename_utf16_valid": True},
    "source_viewer_locator": {"record_cursor": 16, "report_citation_manifest_hash": "a" * 64, "locator_sha256": "b" * 64, "qc_prep_item": 9},
    "raw": {"major_version": 3, "attribute_list_resolution": {"resolved": False, "commercial_grade_ready": False}},
}
WRITTEN = {
    "parser": "windows-usn-native", "parser_version": "windows-filesystem-v11", "file_path": "Users/a/plan.docx", "usn": 9001,
    "source_viewer_locator": {"record_cursor": 16, "locator_sha256": "c" * 64},
    "raw": {"major_version": 3, "attribute_list_resolution": {"resolved": False}},
}


def artifact_id(details: dict[str, object]) -> str:
    payload = artifact_store.attach_artifact_record_contracts(
        {"artifacts": [{"artifact_type": "usn-record", "path": "$J", "details": details}]}, kind="windows-filesystem", root="C:/e", include_fields=False
    )
    return payload["artifacts"][0]["artifact_record"]["artifact_id"]


class RetiredDetailsTests(unittest.TestCase):
    def test_the_row_of_an_earlier_result_keeps_its_id_its_replay_match_and_its_mark(self) -> None:
        self.assertEqual(artifact_id(EARLIER), artifact_id(WRITTEN))
        self.assertEqual(follow([EARLIER], [WRITTEN]), {0: 0})
        with tempfile.TemporaryDirectory() as folder:
            run = _Rows(Path(folder), folder, "C:/e")
            rows = [
                {"artifact_type": "usn-record", "path": "$J", "details": details, "artifact_record": {"artifact_id": name, "commercial_grade_blockers": blockers}}
                for details, name, blockers in ((EARLIER, "artifact-1", ["x"]), (WRITTEN, "artifact-2", []))
            ]
            for suffix in (None, ["details"], ["details", "source_viewer_locator"]):
                with self.subTest(suffix=suffix):
                    self.assertEqual(run.identity(rows[0], suffix), run.identity(rows[1], suffix))

    def test_a_row_that_states_its_limit_is_the_row_that_did_not(self) -> None:
        cut = {"columns_truncated": True, "table_column_count": 120}
        table = {"table": "wide", "row_count": 3, "columns": ["a"]}

        def android(entry: dict[str, object]) -> dict[str, object]:
            return {"package": "a.b", "android_app_data_profile": {"sqlite_schema_inventory": {"table_count": 1, "tables": [entry]}}}

        apk = {"package": "a.b", "string_pivots": [], "dex_count": 1}
        plist = {"plist_name": "Info.plist", "metadata": {"device_name": "Phone", "available_key_count": 91}}
        chat = {"archive_entry_name": "conversations.json", "ai_conversation_candidate_count": 200}
        string = {"executable_path": "C:/a.exe", "source_offset": 22, "string_candidate_total": 40}
        rows = (
            (apk, {**apk, "string_scan_limit_bytes": 1048576, "string_scan_incomplete_entry_count": 1,
                   "string_scan_incomplete_entries": ["classes.dex"], "legal_limitations": ["x"]}, {**apk, "dex_count": 2}),
            (android(table), android({**table, **cut}), android({**table, "row_count": 4})),
            ({"table_summaries": [table]}, {"table_summaries": [{**table, **cut}], "tables_truncated": True, "database_table_count": 105},
             {"table_summaries": [{**table, "row_count": 4}]}),
            (plist, {**plist, "available_keys_truncated": True, "legal_limitations": ["x"]},
             {**plist, "metadata": {**plist["metadata"], "device_name": "Other"}}),
            ({"sqlite_schema_inventory": {"tables": [table]}}, {"sqlite_schema_inventory": {"tables": [{**table, **cut}]}},
             {"sqlite_schema_inventory": {"tables": [{**table, "table": "other"}]}}),
            (chat, {**chat, "conversation_limit_reached": True, "archive_entry_total": 46, "archive_entries_truncated": True,
                    "legal_limitations": ["x"]}, {**chat, "ai_conversation_candidate_count": 199}),
            (string, {**string, "nearby_offsets": [0, 22], "nearby_string_count": 40, "cluster_window_bytes": 4096,
                      "execution_caveat": "x", "legal_limitations": ["x"]}, {**string, "source_offset": 23}),
        )
        for earlier, written, other in rows:
            with self.subTest(written=written):
                self.assertEqual(artifact_id(earlier), artifact_id(written))
                self.assertEqual(follow([earlier], [written]), {0: 0})
                self.assertNotEqual(artifact_id(written), artifact_id({**written, **other}))

    def test_every_evidence_value_still_tells_rows_apart(self) -> None:
        for path, value in (
            (("usn",), 9002), (("file_path",), "Users/a/other.docx"), (("source_viewer_locator", "record_cursor"), 17),
            (("raw", "major_version"), 2), (("raw", "attribute_list_resolution", "resolved"), True),
        ):
            with self.subTest(path=path):
                other = copy.deepcopy(WRITTEN)
                holder = other
                for name in path[:-1]:
                    holder = holder[name]  # type: ignore[assignment]
                holder[path[-1]] = value
                self.assertNotEqual(artifact_id(EARLIER), artifact_id(other))
                self.assertEqual(follow([EARLIER], [other]), {})

    def test_evidence_that_uses_a_retired_name_stays(self) -> None:
        name, block = "commercial_grade_ready", "commercial_uplift_evidence"
        for holder in ("data", "event_data", "raw", "decoded_values", "attachments"):
            evidence = {holder: [{name: "A", block: {"b": 1}}] if holder == "attachments" else {name: "A", block: {"b": 1}}}
            with self.subTest(holder=holder):
                self.assertEqual(retired_details.without_retired_details(evidence), evidence)
        event = {"data": {name: "A"}, name: "A", block: "text of an event"}
        self.assertEqual(retired_details.without_retired_details(event), event)
        secret = {"secret_value_metadata": {"gap_id": {"size": 4, "commercial_grade_ready": False}}}
        self.assertEqual(retired_details.without_retired_details(secret), {"secret_value_metadata": {"gap_id": {"size": 4}}})

    def test_an_indicator_bookmark_finds_its_row(self) -> None:
        written = {"type": "url", "value": "http://a.test/", "count": 2, "sources": [], "ti_enrichment": {"feed_name": "f"}}
        earlier = {
            **written, "commercial_gap_ids": ["#63"], "ready_for_court_report": False, "indicator_row_hash": "a" * 64,
            "ioc_ti_indicator_manifest": {"count": 2}, "ioc_ti_indicator_manifest_hash": "b" * 64,
            "ti_enrichment": {"feed_name": "f", "commercial_gap_ids": ["#63"], "feed_row_hash": "c" * 64},
        }
        with tempfile.TemporaryDirectory() as folder:
            run = _Rows(Path(folder), folder, "C:/e")
            self.assertEqual(run.identity(earlier), run.identity(written))
            self.assertNotEqual(run.identity(earlier), run.identity({**written, "count": 3}))
