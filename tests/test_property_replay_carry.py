"""Carry review decisions across a relocated replay and a change of EVTX engine (#124, #154)."""

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from hypothesis import example, given, settings
from hypothesis import strategies as st

from rapidtriage.artifacts.windows.eventlog import triage_eventlog_details
from rapidtriage.core import review_carryover as carry
from rapidtriage.core.case import create_or_update_case_payload, save_case_payload
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME, run_case_id


def write_run(folder, order, engine, extra):
    folder.mkdir()
    root = folder / "selection"
    root.mkdir()
    rows = [
        {
            "artifact_type": "eventlog-event", "provider": "eventlog", "supported": True,
            "path": str(root / "sample.evtx"),
            "details": {"record_id": identifier, "native_evtx_engine": engine, **extra},
        }
        for identifier in order
    ]
    output = folder / "events.json"
    payload = {
        "command": "artifacts", "kind": "eventlog", "root": str(root),
        "generated_at": "2026-01-01T00:00:00Z",
        "provider": {"name": "eventlog", "description": "", "target_platform": "windows", "supported": True},
        "summary": {"artifact_count": len(rows), "artifact_type_counts": {"eventlog-event": len(rows)}},
        "artifacts": rows,
    }
    output.write_text(json.dumps(payload), encoding="utf-8")
    summary = {"root": str(root), "outputs": {"artifacts_eventlog": str(output)}}
    (folder / carry.RUN_SUMMARY_FILE_NAME).write_text(json.dumps(summary), encoding="utf-8")
    database = CaseDatabase(folder / CASE_DB_FILE_NAME)
    database.import_run_output(summary, case_id=run_case_id(folder), hash_files=False)
    return summary, database


DECISIONS = st.dictionaries(
    keys=st.integers(1, 100),
    values=st.tuples(st.sampled_from(("relevant", "excluded", "needs-review")), st.booleans(), st.text(alphabet="xy가", max_size=6)),
    min_size=1, max_size=4,
)


class ReplayCarryProperties(unittest.TestCase):
    def setUp(self):
        # WHY: provenance: these are bookmarks of earlier versions, which do not name the content of the output they were saved on.
        self.enterContext(mock.patch("rapidtriage.core.case_db.output_contents.output_mark", return_value=""))
        # WHY: timestamp: the files are written again within the second of the bookmark; the rule on their times has its own test.
        self.enterContext(mock.patch("rapidtriage.core.bookmark_state._older_than_output", return_value=False))

    def check_replay(self, decisions, order, new_provenance):
        with tempfile.TemporaryDirectory() as tmp:
            original, replay = Path(tmp).resolve() / "original", Path(tmp).resolve() / "replay"
            old, database = write_run(original, decisions, "python", {})
            new, _ = write_run(replay, order, "rust", new_provenance)
            case_path = original / carry.CASE_JSON_FILE_NAME
            source = Path(old["outputs"]["artifacts_eventlog"])
            for index, (identifier, (status, include, note)) in enumerate(decisions.items()):
                tags = [f"label-{identifier}"]
                database.mark_review(
                    case_id=run_case_id(original), target_type="artifact", target_id=str(index + 1),
                    status=status, include_in_report=include, note=note, tags=tags,
                )
                bookmark = create_or_update_case_payload(
                    case_path, source_path=source, source_pointer=f"/artifacts/{index}",
                    review_status=status, include_in_report=include, note=note, tags=tags,
                )
                save_case_payload(case_path, bookmark)

            record = carry.carry_review_decisions(
                original_output=original, recorded_output_dir=str(original), recorded_root=old["root"],
                replay_output=replay, replay_summary=new,
            )
            count = len(decisions)
            expected = {"found": count, "carried": count, "not_carried": 0}
            no_memory = {"found": 0, "carried": 0, "not_carried": 0}
            self.assertEqual(
                record["summary"],
                {"case_db_marks": expected, "case_bookmarks": expected, "case_memory": no_memory},
                record,
            )

            with closing(sqlite3.connect(replay / CASE_DB_FILE_NAME)) as connection:
                stored = connection.execute("SELECT target_id, status, include_in_report, note, tags_json FROM review_mark").fetchall()
            self.assertCountEqual(
                [(order[int(target_id) - 1], status, bool(include), note, json.loads(tags)) for target_id, status, include, note, tags in stored],
                [(key, status, include, note, [f"label-{key}"]) for key, (status, include, note) in decisions.items()],
            )
            bookmarks = json.loads((replay / carry.CASE_JSON_FILE_NAME).read_text(encoding="utf-8"))["bookmarks"]
            self.assertCountEqual((mark["reference"]["pointer"] for mark in bookmarks), [f"/artifacts/{index}" for index in range(count)])
            for mark in bookmarks:
                index = int(mark["reference"]["pointer"].split("/")[-1])
                identifier = order[index]
                self.assertEqual((mark["review"]["status"], mark["review"]["include_in_report"], mark["note"]), decisions[identifier])
                self.assertEqual(mark["tags"], [f"label-{identifier}"])

    @settings(max_examples=14, derandomize=True, database=None, deadline=None)
    @given(decisions=DECISIONS, data=st.data())
    def test_all_marks_follow_the_evidence_when_rows_move(self, decisions, data):
        self.check_replay(decisions, data.draw(st.permutations(tuple(decisions))), {})

    @settings(max_examples=12, derandomize=True, database=None, deadline=None)
    @given(stale=st.lists(st.booleans(), min_size=1, max_size=5))
    def test_bookmarks_only_carry_if_the_saved_row_still_matches(self, stale):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            original, replay = base / "original", base / "replay"
            ids = list(range(len(stale)))
            old, _ = write_run(original, ids, "python", {})
            # A later edit is present in both outputs. Only the saved bookmark digest detects it.
            new, _ = write_run(replay, [identifier + 100 if stale[identifier] else identifier for identifier in ids], "python", {})
            source = Path(old["outputs"]["artifacts_eventlog"])
            case = original / carry.CASE_JSON_FILE_NAME
            payload = json.loads(source.read_text(encoding="utf-8"))
            for identifier in ids:
                mark = create_or_update_case_payload(case, source_path=source, source_pointer=f"/artifacts/{identifier}", note=str(identifier))
                save_case_payload(case, mark)
                if stale[identifier]:
                    payload["artifacts"][identifier]["details"]["record_id"] += 100
            source.write_text(json.dumps(payload), encoding="utf-8")
            record = carry.carry_review_decisions(
                original_output=original, recorded_output_dir=str(original), recorded_root=old["root"],
                replay_output=replay, replay_summary=new,
            )
            self.assertCountEqual(
                [(mark["note"], mark["carried"], mark.get("reason")) for mark in record["case_bookmarks"]],
                [(str(identifier), not stale[identifier], "original-row-stale" if stale[identifier] else None) for identifier in ids],
            )

    @settings(max_examples=12, derandomize=True, database=None, deadline=None)
    @example(ids=[0, 1], index=0, rotation=0)
    @given(ids=st.lists(st.integers(0, 50), min_size=2, max_size=5, unique=True),
           index=st.integers(0, 4), rotation=st.integers(0, 3))
    def test_reordered_original_still_carries_a_uniquely_identifiable_bookmark(self, ids, index, rotation):
        selected = index % len(ids)
        shift = 1 + rotation % (len(ids) - 1)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            original, replay = base / "original", base / "replay"
            old, _ = write_run(original, ids, "python", {})
            new, _ = write_run(replay, ids, "python", {})
            source = Path(old["outputs"]["artifacts_eventlog"])
            case = original / carry.CASE_JSON_FILE_NAME
            mark = create_or_update_case_payload(case, source_path=source, source_pointer=f"/artifacts/{selected}", note="reviewed")
            save_case_payload(case, mark)
            payload = json.loads(source.read_text(encoding="utf-8"))
            rows = payload["artifacts"]
            payload["artifacts"] = rows[shift:] + rows[:shift]
            source.write_text(json.dumps(payload), encoding="utf-8")
            record = carry.carry_review_decisions(
                original_output=original, recorded_output_dir=str(original), recorded_root=old["root"],
                replay_output=replay, replay_summary=new,
            )
            (decision,) = record["case_bookmarks"]
            self.assertTrue(decision["carried"], decision)
            self.assertEqual(decision["replay_pointer"], f"/artifacts/{selected}")

    def test_nested_bookmark_follows_a_reordered_sidecar_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            original, replay = base / "original", base / "replay"
            old, _ = write_run(original, [0, 1], "python", {})
            new, _ = write_run(replay, [1, 0], "python", {})
            for summary in (old, new):
                source = Path(summary["outputs"]["artifacts_eventlog"])
                payload = json.loads(source.read_text(encoding="utf-8"))
                sidecar = source.with_suffix(".jsonl")
                sidecar.write_text("".join(json.dumps(row) + "\n" for row in payload["artifacts"]), encoding="utf-8")
                payload.update(artifacts=[], records_file=sidecar.name, records_path=str(sidecar))
                source.write_text(json.dumps(payload), encoding="utf-8")

            source = Path(old["outputs"]["artifacts_eventlog"])
            case = original / carry.CASE_JSON_FILE_NAME
            save_case_payload(case, create_or_update_case_payload(
                case, source_path=source, source_pointer="/artifacts/0/details", note="reviewed",
            ))
            record = carry.carry_review_decisions(
                original_output=original, recorded_output_dir=str(original), recorded_root=old["root"],
                replay_output=replay, replay_summary=new,
            )
            (decision,) = record["case_bookmarks"]
            self.assertTrue(decision["carried"], decision)
            self.assertEqual(decision["replay_pointer"], "/artifacts/1/details")
            (bookmark,) = json.loads((replay / carry.CASE_JSON_FILE_NAME).read_text(encoding="utf-8"))["bookmarks"]
            self.assertEqual(bookmark["reference"]["row_sha256"], carry.source_row_sha256(
                {"record_id": 0, "native_evtx_engine": "python"},
            ))

    def test_a_truncated_sidecar_line_is_reported_not_raised(self):
        for damaged, reason in (("replay", "replay-output-unreadable"), ("original", "original-row-unreadable")):
            with self.subTest(damaged=damaged), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp).resolve()
                original, replay = base / "original", base / "replay"
                old, _ = write_run(original, [0, 1], "python", {})
                new, _ = write_run(replay, [0, 1], "python", {})
                for summary in (old, new):
                    source = Path(summary["outputs"]["artifacts_eventlog"])
                    payload = json.loads(source.read_text(encoding="utf-8"))
                    sidecar = source.with_suffix(".jsonl")
                    sidecar.write_text("".join(json.dumps(row) + "\n" for row in payload["artifacts"]), encoding="utf-8")
                    payload.update(artifacts=[], records_file=sidecar.name, records_path=str(sidecar))
                    source.write_text(json.dumps(payload), encoding="utf-8")
                source = Path(old["outputs"]["artifacts_eventlog"])
                case = original / carry.CASE_JSON_FILE_NAME
                save_case_payload(case, create_or_update_case_payload(
                    case, source_path=source, source_pointer="/artifacts/0", note="reviewed",
                ))
                summary = new if damaged == "replay" else old
                with Path(summary["outputs"]["artifacts_eventlog"]).with_suffix(".jsonl").open("a", encoding="utf-8") as handle:
                    handle.write('{"artifact_type": "eventlog-ev')
                record = carry.carry_review_decisions(
                    original_output=original, recorded_output_dir=str(original), recorded_root=old["root"],
                    replay_output=replay, replay_summary=new,
                )
                (decision,) = record["case_bookmarks"]
                self.assertFalse(decision["carried"])
                self.assertTrue(decision["reason"].startswith(reason), decision)
                self.assertTrue((replay / carry.CASE_JSON_FILE_NAME).exists() is False)

    def test_duplicate_digest_in_either_run_leaves_bookmark_unmatched(self):
        for original_order, replay_order, reason in [
            ([0, 0], [0], "row-ambiguous"),
            ([1, 0, 0], [0], "original-row-ambiguous"),
            ([0], [0, 0], "row-ambiguous"),
        ]:
            with self.subTest(original=original_order, replay=replay_order), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp).resolve()
                original, replay = base / "original", base / "replay"
                old, _ = write_run(original, [0], "python", {})
                new, _ = write_run(replay, replay_order, "python", {})
                source = Path(old["outputs"]["artifacts_eventlog"])
                case = original / carry.CASE_JSON_FILE_NAME
                save_case_payload(case, create_or_update_case_payload(
                    case, source_path=source, source_pointer="/artifacts/0", note="reviewed",
                ))
                payload = json.loads(source.read_text(encoding="utf-8"))
                row = payload["artifacts"][0]
                payload["artifacts"] = [
                    {**row, "details": {**row["details"], "record_id": identifier}}
                    for identifier in original_order
                ]
                source.write_text(json.dumps(payload), encoding="utf-8")
                record = carry.carry_review_decisions(
                    original_output=original, recorded_output_dir=str(original), recorded_root=old["root"],
                    replay_output=replay, replay_summary=new,
                )
                (decision,) = record["case_bookmarks"]
                self.assertFalse(decision["carried"])
                self.assertEqual(decision["reason"], reason)
                self.assertFalse((replay / carry.CASE_JSON_FILE_NAME).exists())

    @unittest.skipUnless(
        "timestamp_source" in triage_eventlog_details({"timestamp_source": "System/TimeCreated"}),
        "requires triage EVTX rows that record timestamp provenance (#154)",
    )
    @settings(max_examples=10, derandomize=True, database=None, deadline=None)
    @given(
        decisions=DECISIONS, data=st.data(),
        extra=st.fixed_dictionaries({}, optional={
            "timestamp_source": st.just("System/TimeCreated"),
            "evtx_binxml_status": st.just("decoded"),
            "evtx_channel_hint_source": st.just("binxml-system"),
        }),
    )
    def test_older_rows_carry_across_new_parser_provenance(self, decisions, data, extra):
        self.check_replay(decisions, data.draw(st.permutations(tuple(decisions))), extra)
