"""Cross-tool validation, timeline merge, compare review, search analysis and indicator count defects (hunt4 g)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core.analysis.entities import iter_entities
from rapidtriage.core.analysis.workbook import build_hypothesis_workbook
from rapidtriage.core.artifacts.payload import finalize_artifact_payload
from rapidtriage.core.compare.review import build_compare_review_profile
from rapidtriage.core.cross_tool import datasets
from rapidtriage.core.cross_tool.comparison import compare_datasets
from rapidtriage.core.cross_tool.limits import MAX_REPORT_KEYS
from rapidtriage.core.cross_tool.ntfs import mft_field_index
from rapidtriage.core.cross_tool.trusted_manifest import file_integrity
from rapidtriage.core.indicators.summary import build_indicator_summary
from rapidtriage.core.timeline.builder import TimelineBuilder
from rapidtriage.core.timeline.stats import TimelineStats


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def load_json(self, name: str, payload: object) -> dict[str, object]:
        path = self.root / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return datasets.load_tool_dataset(path.stem, path)


class CrossToolTests(TempCase):
    def test_records_past_the_report_key_limit_are_compared(self) -> None:
        """The reference holds 1,000 rows RapidTriage lacks; their keys sort after the first 5,000 of both sides."""
        shared = [{"record_id": f"a{n:05d}"} for n in range(6000)]
        rapid = self.load_json("rapid.json", shared)
        reference = self.load_json("reference.json", shared + [{"record_id": f"z{n:05d}"} for n in range(1000)])
        comparison = compare_datasets(rapid, reference, min_overlap=0.9)
        self.assertLess(comparison["overlap_ratio"], 0.9)
        self.assertEqual(comparison["status"], "failed")
        self.assertTrue(all("z0" in key for key in comparison["missing_in_rapid_sample"]))
        self.assertTrue(comparison["missing_in_rapid_sample"])
        view = datasets.dataset_report_view(reference)
        self.assertEqual((len(view["keys"]), view["keys_truncated"], view["key_count"]), (MAX_REPORT_KEYS, True, reference["key_count"]))

    def test_run_artifacts_json_is_read_from_its_records_with_profiles_expanded(self) -> None:
        """A run's artifacts_<kind>.json keeps a 200-row preview and moves constant detail blocks to profiles."""
        rows = [
            {
                "provider": "windows-eventlog", "artifact_type": "eventlog-event", "path": "C:/e/Security.evtx",
                "details": {"parser": "evtx-native", "parser_version": "7", "channel": "Security", "event_record_id": n},
            }
            for n in range(1, 251)
        ]
        payload = finalize_artifact_payload({"kind": "eventlog", "artifacts": rows}, records_path=self.root / "artifacts_eventlog.jsonl")
        self.assertTrue(payload["artifacts_preview"])
        dataset = self.load_json("artifacts_eventlog.json", payload)
        self.assertEqual((dataset["row_count"], dataset["truncated"]), (250, False))
        self.assertEqual(dataset["sample_rows"][0]["details.parser"], "evtx-native")
        with self.assertRaises(datasets.CrossToolValidationError):
            datasets.load_tool_dataset("records", self.root / "artifacts_eventlog.jsonl")

    def test_mftecmd_export_of_the_same_record_matches(self) -> None:
        """MFTECmd writes the parent entry number only, the $SI modified time as LastModified0x10, and 7 fraction digits."""
        rapid = self.load_json(
            "rapid.json",
            {"artifacts": [{"artifact_type": "mft-record", "details": {
                "record_number": "42", "parent_reference": str(5 << 48 | 5), "file_path": "\\Users\\kim\\a.txt",
                "timestamp": "2024-01-02T03:04:05.123456+00:00",
            }}]},
        )
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["EntryNumber", "SequenceNumber", "InUse", "ParentEntryNumber", "ParentPath", "FileName", "Created0x10", "LastModified0x10"])
        writer.writerow(["42", "3", "True", "5", ".\\Users\\kim", "a.txt", "2020-01-01 00:00:00.0000000", "2024-01-02 03:04:05.1234567"])
        reference_path = self.root / "mftecmd.csv"
        reference_path.write_text(buffer.getvalue(), encoding="utf-8")
        reference = datasets.load_tool_dataset("mftecmd", reference_path)
        mft = compare_datasets(rapid, reference, min_overlap=0.0)["mft_field_comparison"]
        self.assertEqual(mft["common_record_count"], 1)
        self.assertEqual(mft["mismatch_count"], 0, mft["mismatch_samples"])
        self.assertIn("parent_reference", mft["compared_canonical_fields"])
        self.assertIn("timestamp", mft["compared_canonical_fields"])

    def test_usn_rows_are_not_indexed_as_mft_records(self) -> None:
        usn_row = {"usn": "100", "record_number": "42", "file_path": "/users/a.txt", "record_offset": "4096"}
        mft_row = {"record_number": "42", "file_path": "/users/a.txt"}
        self.assertEqual(len(mft_field_index([usn_row])), 0)
        self.assertGreater(len(mft_field_index([mft_row])), 0)

    def test_source_evidence_directory_is_hashed_in_chunks(self) -> None:
        tree = self.root / "staged"
        (tree / "c").mkdir(parents=True)
        (tree / "c" / "pagefile.sys").write_bytes(b"x" * (3 * 1024 * 1024 + 7))
        digest = hashlib.sha256(b"x" * (3 * 1024 * 1024 + 7)).hexdigest()
        expected = hashlib.sha256(f"c/pagefile.sys|{3 * 1024 * 1024 + 7}|{digest}\n".encode()).hexdigest()
        with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("whole-file read")):
            integrity = file_integrity(tree)
        self.assertEqual((integrity["type"], integrity["sha256"]), ("directory", expected))


class TimelineMergeTests(unittest.TestCase):
    def test_a_row_with_two_equal_times_is_listed_once_in_also_in(self) -> None:
        def event(row_index: int, kind: str) -> dict[str, object]:
            return {
                "timestamp": "2024-05-06T07:08:10+00:00", "timestamp_kind": kind, "timezone": "UTC",
                "event_type": "artifact-file", "record_key": "file|C:/a.txt",
                "details": {"source_record": {"output": "artifacts_fs", "row_index": row_index, "input_file": "a.json"}},
            }

        stats = TimelineStats()
        builder = TimelineBuilder(stats)
        builder.extend([event(0, "created"), event(1, "created"), event(1, "modified")])
        (merged,) = builder.events()
        details = merged["details"]
        self.assertEqual([entry["row_index"] for entry in details["also_in"]], [1])
        self.assertEqual((details["also_in_count"], stats.cross_record_merges), (1, 1))
        self.assertEqual(merged["labels"], ["created", "modified"])


class CompareReviewTests(unittest.TestCase):
    def test_a_blank_review_note_keeps_the_next_note_on_its_comparison(self) -> None:
        results = [{"comparison_id": "a", "status": "different"}, {"comparison_id": "b", "status": "different"}]
        profile = build_compare_review_profile(results=results, mode="baseline", input_records=[], review_notes=["", "about b"])
        self.assertEqual([row["review_note"] for row in profile["review_queue"]], ["", "about b"])
        self.assertEqual((profile["review_notes"], profile["review_note_count"]), (["about b"], 1))


class SearchAnalysisTests(unittest.TestCase):
    def test_sids_ips_and_dates_are_not_phone_numbers(self) -> None:
        text = "sid S-1-5-21-1234567890-1234567890-1234567890-1001; ip 192.168.100.200; at 2024-01-02 03:04; call +1 415-555-0100"
        self.assertEqual([value for kind, value in iter_entities(text) if kind == "phone"], ["+1 415-555-0100"])

    def test_ai_hypothesis_needs_an_ai_service_word(self) -> None:
        def keys(preview: str) -> list[str]:
            workbook = build_hypothesis_workbook(
                [{"source": "artifacts", "preview": preview}], keywords=[], clusters=[], entities=[], timeline_events=[]
            )
            return [item["key"] for item in workbook["hypotheses"]]

        self.assertNotIn("web-ai-activity", keys('{"details": {"parser": "evtx"}}'))
        self.assertIn("web-ai-activity", keys("visited https://chatgpt.com/c/1"))


class IndicatorSourceCapTests(TempCase):
    def summary(self, rows: list[dict[str, object]]) -> dict[str, object]:
        path = self.root / "artifacts_eventlog.json"
        path.write_text(json.dumps({"kind": "eventlog", "artifacts": rows}), encoding="utf-8")
        return build_indicator_summary({"outputs": {"artifacts_eventlog": str(path)}}, max_sources_per_indicator=1)["summary"]

    def test_a_repeat_in_one_field_is_not_a_cut_source(self) -> None:
        def row(path: str) -> dict[str, object]:
            return {"artifact_type": "eventlog-event", "path": path, "details": {"event_message": "get https://evil.example/x and https://evil.example/x"}}

        self.assertEqual(self.summary([row("C:/e/Security.evtx")])["sources_truncated_indicator_count"], 0)
        self.assertGreater(self.summary([row("C:/e/Security.evtx"), row("C:/e/System.evtx")])["sources_truncated_indicator_count"], 0)


if __name__ == "__main__":
    unittest.main()
