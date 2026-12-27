"""Decisions on results that were processed again, in the orders where they could end up on other evidence."""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from rapidtriage.cli.runops import carry_replay_review_decisions
from rapidtriage.core.analysis_state import STATE_FILE_NAME
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.base import now_iso
from rapidtriage.core.case_db.case_memory import (
    MemoryDraft,
    MemorySource,
    write_entries,
)
from rapidtriage.core.case_db.earlier_decisions import (
    ANALYSED_BEFORE,
    EVIDENCE_CHANGED,
    UNFINISHED,
    earlier_targets,
)
from rapidtriage.core.disk_image.extraction import raw_image_source_signature
from rapidtriage.core.e01.checkpoint import NATIVE_PARTITION_TOOL
from rapidtriage.core.e01.segments import e01_source_signature
from rapidtriage.core.e01.stage_folder import claim_extraction_folder
from rapidtriage.core.evidence_state import (
    NO_STATE,
    EvidenceState,
    evidence_content,
)
from rapidtriage.core.extraction_failures.stage_files import RAW_IMAGE_STAGE_STATUS_NAME
from rapidtriage.core.run.input_preparation import set_unproven_copy_aside
from rapidtriage.core.run.pipeline import run_triage_mode
from tests.earlier_decision_support import (
    GONE,
    LIVE,
    SKIPPED,
    ProcessedStickCase,
    stick,
)


class EarlierDecisionCaseTests(ProcessedStickCase):
    def note(self, text: str, locator: str = "/candidates/0") -> None:
        """A note on a row of the file list, without a verdict."""
        _client, _run, case = self.open()
        with CaseDatabase(self.folder / "rapidtriage-case.db").write_transaction() as connection:
            ordinal = int(locator.rsplit("/", 1)[1])
            last = connection.execute("SELECT MAX(evidence_source_id) FROM file_record").fetchone()[0]
            row = connection.execute("SELECT id FROM file_record WHERE evidence_source_id = ? ORDER BY id LIMIT 1 OFFSET ?", (last, ordinal)).fetchone()
            source = MemorySource("files", "", locator, "file_record", str(row[0]), "0" * 64)
            write_entries(connection, case["case_id"], [MemoryDraft("fact", text, sources=[source])], author="kim")

    def replay(self) -> dict[str, object]:
        """Process the image as it is now into another folder, as ``run --replay-audit`` does; its list of earlier decisions."""
        original, self.folder = self.folder, self.base / "replay"
        self.process()
        summary = json.loads((self.folder / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
        root = json.loads((original / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))["scan_scope_root"]
        carry_replay_review_decisions({"output_dir": str(original), "recorded_output_dir": str(original), "recorded_scan_scope_root": root}, self.folder, summary)
        return self.shown()

    def test_a_confirmed_note_is_asked_for_again_after_the_next_change(self) -> None:
        self.write()
        self.process()
        self.note("about the file")
        for changed in (LIVE, GONE):
            self.write(changed)
            self.process(resume=True)
            client, run, _case = self.open()
            url = f"/api/runs/{run}/earlier-decisions"
            listed = client.get(url).json()
            self.assertEqual([(entry["source"], entry["memos"], entry["reason"]) for entry in listed["entries"]], [("memo", ["about the file"], EVIDENCE_CHANGED)])
            answer = client.post(url, json={"answer": "confirm", "ids": [listed["entries"][0]["id"]], "outputs_id": listed["outputs_id"]})
            self.assertEqual(answer.json()["refused"], [])
            self.assertEqual(client.get(url).json()["entries"], [])
            self.process(resume=True)
            client, run, _case = self.open()
            self.assertEqual(client.get(f"/api/runs/{run}/earlier-decisions").json()["entries"], [])
            self.assertIn("about the file", client.post(f"/api/runs/{run}/case-report", json={"include_case_memory": True}).json()["markdown"])

    def test_a_replay_carries_nothing_that_waits_in_the_original_and_no_answered_one(self) -> None:
        self.write()
        self.process()
        notes = self.decide()
        self.note("memo on the old row")
        self.write(LIVE)
        self.process(resume=True)
        client, run, _case = self.open()
        url = f"/api/runs/{run}/earlier-decisions"
        listed = client.get(url).json()
        aside = [entry["id"] for entry in listed["entries"] if entry["note"] == "docs 0"]
        client.post(url, json={"answer": "set-aside", "ids": aside, "outputs_id": listed["outputs_id"]})
        marks, submitted, left = self.replay()
        self.assertEqual((marks, submitted, {entry["reason"] for entry in left["entries"]}), (set(), set(), {EVIDENCE_CHANGED}))
        self.assertEqual({entry["note"] for entry in left["entries"]}, notes - {"docs 0"} | {"memo on the old row"})
        client, run, _case = self.open()
        self.assertNotIn("memo on the old row", client.post(f"/api/runs/{run}/case-report", json={"include_case_memory": True}).json()["markdown"])

    def test_a_replay_of_a_stopped_run_knows_that_the_old_summary_is_not_of_its_outputs(self) -> None:
        self.write()
        self.process()
        self.write(LIVE)
        with mock.patch("rapidtriage.core.run.stages.build_run_case_db", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.process(resume=True)
        self.decide()
        self.write()
        marks, submitted, listed = self.replay()
        self.assertEqual((marks, submitted, {entry["reason"] for entry in listed["entries"]}), (set(), set(), {UNFINISHED}))

    def test_counts_and_tags_hold_only_the_attached_decisions(self) -> None:
        self.write()
        self.process()
        self.decide()
        self.write(LIVE)
        self.process(resume=True)
        client, run, case = self.open()
        counts = client.get(f"/api/runs/{run}/review-counts").json()
        self.assertEqual((counts["by_status"], counts["case_json"]), ({}, {"bookmarks": 0, "include_in_report": 0}))
        self.assertEqual(client.get(f"/api/runs/{run}").json()["summary"]["summary"]["counts"]["review_items"], 0)
        package = client.get(f"/api/runs/{run}/validation-package").json()
        self.assertEqual(package["review_status"]["bookmark_count"], 0)
        with closing(sqlite3.connect(self.folder / "rapidtriage-case.db")) as connection:
            connection.row_factory = sqlite3.Row
            self.assertTrue(earlier_targets(connection, case["case_id"]))
        found = CaseDatabase(self.folder / "rapidtriage-case.db").search_case(case_id=case["case_id"], keywords=["note"], review_status="relevant")
        self.assertEqual(found["matches"], [])

    def test_what_an_earlier_version_linked_or_moved_is_not_followed(self) -> None:
        self.write()
        self.process()
        self.decide()
        self.write(LIVE)
        self.process(resume=True)
        with closing(sqlite3.connect(self.folder / "rapidtriage-case.db")) as connection, connection:
            connection.execute("CREATE TABLE evidence_row_link (target_type TEXT, target_id TEXT, current_id TEXT, linked_at TEXT)")
            old, new = (connection.execute(f"SELECT {side}(id) FROM file_record").fetchone()[0] for side in ("MIN", "MAX"))
            connection.execute("INSERT INTO evidence_row_link VALUES ('file_record', ?, ?, '')", (str(old), str(new)))
        path = self.folder / "rapidtriage-case.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        for bookmark in payload["bookmarks"]:
            bookmark.pop("earlier", None)
            del bookmark["reference"]["output_content"]
            bookmark["created_at"] = "2999-01-01T00:00:00+00:00"
            bookmark["review_history"] = [{"action": "updated", "actor": "run --resume", "changed_fields": ["reference"]}]
        path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        marks, submitted, listed = self.shown()
        self.assertEqual((marks, submitted), (set(), set()))
        self.assertEqual({entry["reason"] for entry in listed["entries"] if entry["source"] == "bookmark"}, {NO_STATE.reason})

    def test_bookmarks_made_after_an_upgrade_stay_when_nothing_was_written(self) -> None:
        self.write()
        with mock.patch("rapidtriage.core.run.pipeline.evidence_state", return_value=NO_STATE):
            self.process()
        self.process(resume=True)
        notes = self.decide()
        for _ in range(2):
            self.process(resume=True)
            marks, submitted, listed = self.shown()
            self.assertEqual((marks, submitted, listed["entries"]), (notes, notes, []))

    def test_a_moved_output_folder_keeps_the_decisions_on_the_files_taken_out_of_the_image(self) -> None:
        self.write()
        self.process()
        notes = self.decide()
        self.folder = self.folder.rename(self.base / "moved here")
        self.process(resume=True)
        marks, submitted, listed = self.shown()
        self.assertEqual((marks, submitted, [entry["reason"] for entry in listed["entries"]]), (notes, notes, []))

    def test_the_case_database_alone_and_other_runs_in_it_keep_what_belongs_together(self) -> None:
        self.write()
        self.process()
        notes = self.decide()
        case_id = self.open()[2]["case_id"]
        own, own_image = self.folder, self.image
        # WHY: provenance: another run imported into this database is not a later result of the same evidence.
        self.folder, self.image = self.base / "other", self.base / "other.dd"
        self.write(LIVE)
        self.process()
        other = json.loads((self.folder / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
        self.folder, self.image = own, own_image
        CaseDatabase(own / "rapidtriage-case.db").import_run_output(other, case_id=case_id, hash_files=False)

        def left(path: Path) -> int:
            with closing(sqlite3.connect(path)) as connection:
                connection.row_factory = sqlite3.Row
                return len(earlier_targets(connection, case_id))

        self.assertEqual(left(own / "rapidtriage-case.db"), 0)
        self.folder = own.rename(self.base / "moved")
        self.write(LIVE)
        self.process(resume=True)
        (self.base / "alone").mkdir()
        copied = shutil.copy2(self.folder / "rapidtriage-case.db", self.base / "alone")
        self.assertEqual((left(self.folder / "rapidtriage-case.db"), left(Path(copied))), (len(notes), len(notes)))

    def test_a_copied_case_database_knows_the_imports_of_an_earlier_version(self) -> None:
        self.write()
        with mock.patch("rapidtriage.core.case_db.database.run_import.own_folder_record", return_value={}):
            self.process()
            notes = self.decide()
        self.write(LIVE)
        self.process(resume=True)
        case_id = self.open()[2]["case_id"]
        copied = shutil.copy2(self.folder / "rapidtriage-case.db", self.base / "alone.db")
        with closing(sqlite3.connect(copied)) as connection:
            connection.row_factory = sqlite3.Row
            self.assertEqual(len(earlier_targets(connection, case_id)), len(notes))

    def test_notes_of_a_moved_folder_are_not_lost_in_a_replay(self) -> None:
        self.write()
        self.process()
        self.note("about the file")
        self.folder = self.folder.rename(self.base / "moved")
        self.process(resume=True)
        found = self.replay()[2]["entries"]
        client, run, _case = self.open()
        report = client.post(f"/api/runs/{run}/case-report", json={"include_case_memory": True}).json()["markdown"]
        self.assertEqual(("about the file" in report) + sum(entry["note"] == "about the file" for entry in found), 1)

    def test_confirmed_notes_come_back_after_a_run_in_another_mode(self) -> None:
        self.write()
        self.process()
        last = len(self.rows("files")) - 1
        for number in range(last + 1):
            self.note(f"note {number}", f"/candidates/{number}")
        self.write(LIVE)
        self.process(resume=True)
        client, run, _case = self.open()
        url = f"/api/runs/{run}/earlier-decisions"
        listed = client.get(url).json()
        client.post(url, json={"answer": "confirm", "ids": [entry["id"] for entry in listed["entries"]], "outputs_id": listed["outputs_id"]})
        for mode in ("hacking", "fraud"):
            self.process(resume=True, mode=mode)
        client, run, _case = self.open()
        self.assertEqual(client.get(f"/api/runs/{run}/earlier-decisions").json()["entries"], [])

    def test_a_note_cites_its_row_where_a_run_in_another_mode_puts_it(self) -> None:
        self.write()
        self.process()
        hit = next(number for number, row in enumerate(self.rows("timeline")) if row["event_type"] == "file-modified")
        client, run, case = self.open()
        answer = client.post(f"/api/runs/{run}/memory", json={"entries": [{"kind": "fact", "text": "a file event", "claim_level": "observed", "sources": [{"collection": "timeline", "locator": f"/events/{hit}"}]}]})
        self.assertEqual(answer.status_code, 200, answer.text)
        self.process(resume=True, mode="hacking")
        rows = self.rows("timeline")
        client, run, case = self.open()
        report = client.post(f"/api/runs/{run}/case-report", json={"include_case_memory": True}).json()["markdown"]
        self.assertIn("a file event", report)
        self.assertNotIn("작성 당시와 다름", report)
        cited = int(report.split("timeline /events/")[1].split(" ")[0])
        self.assertEqual(rows[cited]["event_type"], "file-modified")

    def test_a_bookmark_of_an_earlier_version_can_be_confirmed_where_its_row_still_stands(self) -> None:
        self.write()
        self.process()
        self.decide()
        path = self.folder / "rapidtriage-case.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        for bookmark in payload["bookmarks"]:
            del bookmark["reference"]["output_content"]
            bookmark["created_at"] = "2020-01-01T00:00:00+00:00"
        path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        listed = self.shown()[2]
        self.assertEqual((len(listed["entries"]), [entry["id"] for entry in listed["entries"] if entry["row_now"] is None]), (len(payload["bookmarks"]), []))

    def test_an_image_whose_state_is_unknown_gives_a_notice_on_a_resume(self) -> None:
        self.write()
        unknown = EvidenceState("", "해시를 계산하지 않았습니다")
        with mock.patch("rapidtriage.core.run.pipeline.evidence_state", return_value=unknown):
            self.process()
            self.process(resume=True)
        client, run, _case = self.open()
        self.assertIn("확인할 수 없는 채", json.dumps(client.get(f"/api/runs/{run}/problems").json(), ensure_ascii=False))

    def test_a_verdict_on_an_analysis_of_the_earlier_image_waits(self) -> None:
        self.write()
        self.process()
        client, run, case = self.open()
        analysis = "a" * 12
        folder = self.folder / "analyses" / analysis
        folder.mkdir(parents=True)
        state = {"analysis_id": analysis, "kind": "carve", "status": "completed", "row_count": 1, "started_at": now_iso()}
        (folder / STATE_FILE_NAME).write_text(json.dumps(state), encoding="utf-8")
        CaseDatabase(self.folder / "rapidtriage-case.db").mark_review(case_id=case["case_id"], target_type="analysis_row", target_id=f"{analysis}/0", status="relevant")
        self.process(resume=True)
        self.assertEqual(self.shown()[2]["entries"], [])
        self.write(LIVE)
        self.process(resume=True)
        self.assertEqual([(entry["id"], entry["reason"]) for entry in self.shown()[2]["entries"]], [(f"analysis_row:{analysis}/0", ANALYSED_BEFORE)])

    def test_two_images_in_one_case_database_of_that_name_keep_both_decisions(self) -> None:
        summaries = []
        for name in ("one", "two"):
            self.folder, self.image = self.base / name, self.base / f"{name}.dd"
            self.write(LIVE if name == "two" else "")
            self.process()
            summaries.append(json.loads((self.folder / "rapidtriage-run-summary.json").read_text(encoding="utf-8")))
        (self.base / "case").mkdir()
        database = CaseDatabase(self.base / "case" / "rapidtriage-case.db")
        database.import_run_output(summaries[0], case_id="CASE-1", hash_files=False)
        database.mark_review(case_id="CASE-1", target_type="file_record", target_id="1", status="relevant", include_in_report=True)
        database.import_run_output(summaries[1], case_id="CASE-1", hash_files=False)
        with closing(sqlite3.connect(database.path)) as connection:
            connection.row_factory = sqlite3.Row
            self.assertEqual(earlier_targets(connection, "CASE-1"), {})

    def test_the_report_says_that_the_evidence_was_written_to_after_the_run(self) -> None:
        self.write()
        self.process()
        for changed in (False, True):
            if changed:
                self.write(LIVE)
            client, run, _case = self.open()
            report = client.post(f"/api/runs/{run}/case-report", json={}).json()["markdown"]
            self.assertIs("이 결과를 만든 뒤에 증거 파일에 변경 기록이 생겼습니다" in report, changed)


class EvidencePartTests(unittest.TestCase):
    def test_files_taken_out_of_an_image_are_used_again_only_in_the_same_state(self) -> None:
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, signature in (("disk.dd", lambda path, state: raw_image_source_signature([path], state)), ("disk.E01", e01_source_signature)):
            image = base / name
            image.write_bytes(b"x")
            stage = base / f"stage {name}"
            (stage / "filesystem").mkdir(parents=True)
            (stage / "filesystem" / "a.txt").write_bytes(b"a")
            earlier = {"source_signature": signature(image, "state 1")}
            self.assertEqual(claim_extraction_folder(stage, stage / "filesystem", earlier, signature(image, "state 1")), [])
            self.assertTrue(claim_extraction_folder(stage, stage / "filesystem", earlier, signature(image, "state 2")))
            self.assertFalse(stage.exists())

    def test_a_stopped_extraction_of_an_image_of_unknown_state_is_not_resumed(self) -> None:
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        image = base / "disk.dd"
        image.write_bytes(stick())
        called = []
        with (
            mock.patch("rapidtriage.core.run.pipeline.evidence_state", return_value=EvidenceState("", "unknown")),
            mock.patch("rapidtriage.core.run.pipeline.set_unproven_copy_aside", side_effect=called.append),
        ):
            for _ in range(2):
                run_triage_mode(image, mode="fraud", output_dir=base / "out", read_only=True, resume=True, skip_groups=SKIPPED)
        self.assertEqual(called, [(base / "out").resolve()])

    def test_a_run_from_the_start_never_uses_the_sleuth_kit_files_of_an_unknown_state(self) -> None:
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for tool, kept in (({"recovery_tool": "tsk_recover"}, False), ({"partition_tool": NATIVE_PARTITION_TOOL}, True)):
            stage = base / "_disk_image"
            stage.mkdir()
            (stage / RAW_IMAGE_STAGE_STATUS_NAME).write_text(json.dumps({"tool_inputs": tool}), encoding="utf-8")
            set_unproven_copy_aside(base)
            self.assertEqual((stage.exists(), (base / "_disk_image-previous-1").exists()), (kept, True))

    def test_two_partitions_of_one_image_have_two_states(self) -> None:
        state = EvidenceState("same image")
        self.assertNotEqual(state.of_part("e01-derived", "disk.E01", 63), state.of_part("e01-derived", "disk.E01", 2048))
        self.assertEqual(state.of_part("e01-derived", "disk.E01", 63), state.of_part("e01-derived", "disk.E01", 63))

    def test_the_hash_of_the_first_segment_does_not_stand_for_an_e01_set(self) -> None:
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        digest = hashlib.sha256(b"x").hexdigest()
        for name in ("disk.E01", "disk.E02"):
            (base / name).write_bytes(b"x")
            source = {"type": "e01", "source_path": str(base / "disk.E01"), "source_integrity": {"size": 1, "sha256": digest}}
            self.assertEqual(bool(evidence_content({}, source)), name == "disk.E01")


if __name__ == "__main__":
    unittest.main()
