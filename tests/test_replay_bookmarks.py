"""Saved review decisions must follow their evidence when a run is replayed."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from rapidtriage.core import case
from rapidtriage.core import review_carryover as carry


class ReplayBookmarkTests(unittest.TestCase):
    def setUp(self):
        # WHY: timestamp: the files are written again within the second of the bookmark; the rule on their times has its own test.
        self.enterContext(mock.patch("rapidtriage.core.bookmark_state._older_than_output", return_value=False))
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.original = Path(folder.name).resolve() / "original"
        self.replay = self.original.with_name("replay")
        self.original.mkdir()
        self.replay.mkdir()

    def write_events(self, folder, details):
        rows = [
            {"artifact_type": "eventlog-event", "provider": "eventlog", "path": "sample.evtx",
             "supported": True, "details": item}
            for item in details
        ]
        source = folder / "events.json"
        source.write_text(json.dumps({
            "command": "artifacts", "kind": "eventlog", "root": "selection",
            "generated_at": "2026-01-01T00:00:00Z",
            "provider": {"name": "eventlog", "description": "", "target_platform": "windows", "supported": True},
            "summary": {"artifact_count": len(rows), "artifact_type_counts": {"eventlog-event": len(rows)}},
            "artifacts": rows,
        }), encoding="utf-8")
        return source

    def replay_bookmark(self, saved, original, replay, pointer="/artifacts/0"):
        source = self.write_events(self.original, saved)
        case_file = self.original / carry.CASE_JSON_FILE_NAME
        payload = case.create_or_update_case_payload(
            case_file, source_path=source, source_pointer=pointer,
            note="selected", include_in_report=True,
        )
        # WHY: provenance: bookmarks of earlier versions do not name the content of the output they were saved on.
        del payload["bookmarks"][0]["reference"]["output_content"]
        case.save_case_payload(case_file, payload)
        self.write_events(self.original, original)
        self.write_events(self.replay, replay)
        record = carry.carry_review_decisions(
            original_output=self.original, recorded_output_dir=str(self.original), recorded_root="selection",
            replay_output=self.replay, replay_summary={"root": "selection"},
        )
        (decision,) = record["case_bookmarks"]
        return decision

    def assert_unmatched(self, decision, reason):
        self.assertFalse(decision["carried"], decision)
        self.assertEqual(decision["reason"], reason)
        self.assertFalse((self.replay / carry.CASE_JSON_FILE_NAME).exists())

    def test_deleted_event_does_not_pass_review_to_similar_payload(self):
        a, b = ({"data": {"artifact_id": key}} for key in ("a", "b"))
        decision = self.replay_bookmark([a, b], [b, a], [b])
        self.assert_unmatched(decision, "row-changed")

    def test_distinct_originals_with_same_normalized_identity_remain_ambiguous(self):
        a, b = ({"native_evtx_engine": engine} for engine in ("python", "rust"))
        decision = self.replay_bookmark([a, b], [b, a], [b])
        self.assert_unmatched(decision, "row-ambiguous")

    def test_nested_payload_id_follows_a_reordered_replay(self):
        a, b = ({"data": {"artifact_id": key}} for key in ("a", "b"))
        decision = self.replay_bookmark([a, b], [a, b], [b, a], "/artifacts/0/details/data")
        self.assertTrue(decision["carried"], decision)
        self.assertEqual(decision["replay_pointer"], "/artifacts/1/details/data")

    def test_nested_bookmark_does_not_move_to_another_event_with_the_same_payload(self):
        data = {"param1": "Windows Update", "param2": "running"}
        reviewed, later = ({"record_id": record_id, "data": data} for record_id in (1, 2))
        other = {"record_id": 3, "data": {"param1": "Spooler"}}
        decision = self.replay_bookmark([reviewed, other], [other, later], [other, later], "/artifacts/0/details/data")
        self.assert_unmatched(decision, "original-row-stale")

    def test_old_xml_export_row_accepts_only_the_guid_of_its_serialized_provider(self):
        import tempfile

        from rapidtriage.artifacts.windows.eventlog import collect_xml_events

        guid = "{54849625-5478-4994-A5BA-3E3B0328C30D}"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "export.xml"
            path.write_text(
                '<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
                f'<Provider Name="Microsoft-Windows-Security-Auditing" Guid="{guid}"/><EventID>4624</EventID>'
                '<Channel>Security</Channel></System><EventData><Data Name="TargetUserName">alice</Data>'
                "</EventData></Event></Events>",
                encoding="utf-8",
            )
            (record,) = collect_xml_events(path)
        current = dict(record.details)
        self.assertEqual(current["provider_guid"], guid)
        legacy = {key: value for key, value in current.items() if key != "provider_guid"}
        for label, candidate, expected in (
            ("same", current, "same-pointer"),
            ("other", {**current, "provider_guid": guid.replace("5484", "5485")}, "row-changed"),
        ):
            with self.subTest(candidate=label):
                self.original, self.replay = self.original.parent / f"original-{label}", self.replay.parent / f"replay-{label}"
                self.original.mkdir()
                self.replay.mkdir()
                decision = self.replay_bookmark([legacy], [legacy], [candidate])
                self.assertEqual(decision.get("match") or decision.get("reason"), expected)

    def test_old_export_bookmark_accepts_only_the_same_source_guid(self):
        from rapidtriage.artifacts.windows.eventlog import details_from_mapping

        guid = "{00000000-0000-0000-0000-000000000001}"
        other = "{00000000-0000-0000-0000-000000000002}"
        fields = dict(EventID=9000, ProviderName="Fixture", ProviderGuid=guid, Message="plain")
        details = details_from_mapping(
            fields, parser="windows-eventlog-json", source_format="json",
            source_path=Path("sample.json"), source_index=0, source_hashes={},
        )
        legacy = dict(details)
        del legacy["provider_guid"]
        for candidate, expected in (
            ({**details, "provider_guid": other}, "row-changed"),
            ({**details, "provider_guid": other, "data": {**fields, "ProviderGuid": other}}, "row-changed"),
            (details, "same-pointer"),
        ):
            with self.subTest(candidate_guid=candidate["provider_guid"], expected=expected):
                decision = self.replay_bookmark([legacy], [legacy], [candidate])
                self.assertEqual(decision.get("match") or decision.get("reason"), expected)

    def check_projected_export_guid(self, pointer):
        from rapidtriage.artifacts.windows.eventlog import (
            details_from_mapping,
            triage_eventlog_details,
        )

        guid = "{00000000-0000-0000-0000-000000000001}"
        fields = {"EventID": 9000, "ProviderName": "Fixture", "ProviderGuid": guid}
        full = details_from_mapping(
            fields, parser="windows-eventlog-export-import", source_format="json",
            source_path=Path("sample.json"), source_index=0, source_hashes={},
        )
        triage = triage_eventlog_details(full)
        originals, replays = self.original, self.replay
        for label, current, expected in (
            ("full", full, "same-pointer"),
            ("triage", triage, "same-pointer"),
            ("missing", {**triage, "event_data": {}}, "row-changed"),
            ("mismatch", {**triage, "event_data": {"ProviderGuid": "other"}}, "row-changed"),
            ("ambiguous", {**triage, "event_data": {**fields, "Provider-Guid": guid}}, "row-changed"),
            ("truncated", {**triage, "event_data_truncated": True}, "row-changed"),
            ("promoted value truncated", {**triage, "provider_guid_truncated": True}, "row-changed"),
        ):
            with self.subTest(projection=label):
                self.original, self.replay = originals / label, replays / label
                self.original.mkdir()
                self.replay.mkdir()
                legacy = dict(current)
                del legacy["provider_guid"]
                decision = self.replay_bookmark([legacy], [legacy], [current], pointer)
                self.assertEqual(decision.get("match") or decision.get("reason"), expected)
                if expected == "same-pointer":
                    (stored,) = case.load_case_payload(self.replay / carry.CASE_JSON_FILE_NAME)["bookmarks"]
                    self.assertEqual(stored["note"], "selected")
                    self.assertTrue(stored["review"]["include_in_report"])
                    self.assertEqual(stored["reference"]["pointer"], pointer)
                else:
                    self.assertFalse((self.replay / carry.CASE_JSON_FILE_NAME).exists())

    def test_replay_old_export_row_requires_verifiable_promoted_guid(self):
        self.check_projected_export_guid("/artifacts/0")

    def test_replay_old_export_details_require_verifiable_promoted_guid(self):
        self.check_projected_export_guid("/artifacts/0/details")

    def move_rows_to_sidecar(self, source, leading=""):
        payload = json.loads(source.read_text(encoding="utf-8"))
        sidecar = source.with_suffix(".jsonl")
        sidecar.write_text(leading + "".join(json.dumps(row) + "\n" for row in payload["artifacts"]), encoding="utf-8")
        payload.update(artifacts=[], records_file=sidecar.name, records_path=str(sidecar))
        source.write_text(json.dumps(payload), encoding="utf-8")

    def test_many_bookmarks_read_each_run_once(self):
        rows = [{"record_id": index} for index in range(40)]
        source = self.write_events(self.original, rows)
        self.move_rows_to_sidecar(source)
        self.move_rows_to_sidecar(self.write_events(self.replay, rows))
        case_file = self.original / carry.CASE_JSON_FILE_NAME
        selected = range(0, 40, 5)
        for index in selected:
            case.save_case_payload(case_file, case.create_or_update_case_payload(
                case_file, source_path=source, source_pointer=f"/artifacts/{index}", note=str(index),
            ))
        scans, identities = [], []
        iter_rows, identity = carry._Rows.iter_rows, carry._Rows.identity

        def counted_iter_rows(rows_of_run, *args):
            scans.append(rows_of_run.output_dir)
            return iter_rows(rows_of_run, *args)

        def counted_identity(rows_of_run, *args, **kwargs):
            identities.append(rows_of_run.output_dir)
            return identity(rows_of_run, *args, **kwargs)

        with mock.patch.object(carry._Rows, "iter_rows", counted_iter_rows), \
                mock.patch.object(carry._Rows, "identity", counted_identity):
            record = carry.carry_review_decisions(
                original_output=self.original, recorded_output_dir=str(self.original), recorded_root="selection",
                replay_output=self.replay, replay_summary={"root": "selection"},
            )
        self.assertEqual(
            [(decision["carried"], decision.get("replay_pointer")) for decision in record["case_bookmarks"]],
            [(True, f"/artifacts/{index}") for index in selected],
        )
        self.assertEqual(sorted(map(str, scans)), sorted(map(str, (self.original, self.replay))))
        # WHY: one row identity per original row for the copy tally, then a few per bookmark, never rows x bookmarks.
        self.assertLessEqual(len(identities), len(rows) + 3 * len(selected))

    def test_non_row_sidecar_record_does_not_hide_a_duplicate_replay_row(self):
        source = self.write_events(self.original, [{"record_id": 1}])
        case_file = self.original / carry.CASE_JSON_FILE_NAME
        case.save_case_payload(case_file, case.create_or_update_case_payload(
            case_file, source_path=source, source_pointer="/artifacts/0", note="selected",
        ))
        self.move_rows_to_sidecar(self.write_events(self.replay, [{"record_id": 1}, {"record_id": 1}]), leading="null\n")
        record = carry.carry_review_decisions(
            original_output=self.original, recorded_output_dir=str(self.original), recorded_root="selection",
            replay_output=self.replay, replay_summary={"root": "selection"},
        )
        (decision,) = record["case_bookmarks"]
        self.assert_unmatched(decision, "row-ambiguous")

    def test_legacy_evtx_display_row_counts_toward_replay_uniqueness(self):
        record = {"record_id": 7, "evtx_record_offset": 4096, "evtx_record_size": 512, "evtx_record_sha256": "a" * 64}
        legacy_time = "2026-01-01T00:00:01+00:00"
        reviewed = {**record, "timestamp": legacy_time}
        corrected = {
            **record, "timestamp": "2026-01-01T00:00:02+00:00", "timestamp_source": "record-header",
            "evtx_legacy_display_timestamp": legacy_time,
        }
        for replay, expected in [
            ([corrected], "same-evtx-record-display-time-corrected"),
            ([reviewed, corrected], "row-ambiguous"),
        ]:
            with self.subTest(expected=expected):
                (self.replay / carry.CASE_JSON_FILE_NAME).unlink(missing_ok=True)
                decision = self.replay_bookmark([reviewed], [reviewed], replay)
                self.assertEqual(decision.get("match") or decision.get("reason"), expected, decision)
